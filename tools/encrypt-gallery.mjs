#!/usr/bin/env node

import {
	createCipheriv,
	createDecipheriv,
	createHash,
	pbkdf2Sync,
	randomBytes,
} from 'node:crypto';
import {
	mkdir,
	readFile,
	readdir,
	rename,
	rm,
	stat,
	writeFile,
} from 'node:fs/promises';
import path from 'node:path';
import process from 'node:process';
import readline from 'node:readline';

const VERSION = 1;
const KDF_ITERATIONS = 600_000;
const KEY_BYTES = 32;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const HEADER = Buffer.from('PW01', 'ascii');
const IMAGE_PREFIX = 'img-';
const IMAGE_EXTENSION = '.jpg';
const IMAGE_DIGITS = 5;

const MIME_TYPES = new Set([
	'image/jpeg',
	'image/png',
	'image/gif',
	'image/webp',
	'image/avif',
	'image/bmp',
]);

function parseArgs(argv) {
	const result = {
		_: []
	};
	for (let i = 0; i < argv.length; i += 1) {
		const item = argv[i];
		if (item.startsWith('--')) {
			const key = item.slice(2);
			const value = argv[i + 1];
			if (!value || value.startsWith('--')) {
				throw new Error(`Missing value for --${key}`);
			}
			result[key] = value;
			i += 1;
		} else {
			result._.push(item);
		}
	}
	return result;
}

const pipedAnswersPromise = process.stdin.isTTY ?
	null :
	new Promise((resolve, reject) => {
		let input = '';
		process.stdin.setEncoding('utf8');
		process.stdin.on('data', (chunk) => {
			input += chunk;
		});
		process.stdin.on('end', () => {
			const answers = input.split(/\r?\n/);
			if (answers.at(-1) === '') answers.pop();
			resolve(answers);
		});
		process.stdin.on('error', reject);
	});
let pipedAnswers = null;

async function prompt(question, {
	secret = false
} = {}) {
	if (!process.stdin.isTTY || typeof process.stdin.setRawMode !== 'function') {
		pipedAnswers ??= await pipedAnswersPromise;
		process.stdout.write(question);
		if (secret) process.stdout.write('(reading from piped input) ');
		if (pipedAnswers.length === 0) throw new Error('No more input was provided.');
		return pipedAnswers.shift();
	}

	return new Promise((resolve, reject) => {
		let value = '';
		const wasRaw = Boolean(process.stdin.isRaw);
		readline.emitKeypressEvents(process.stdin);
		process.stdin.setRawMode(true);
		process.stdin.resume();
		process.stdout.write(question);

		const cleanup = () => {
			process.stdin.off('keypress', onKeypress);
			process.stdin.setRawMode(wasRaw);
			process.stdin.pause();
			process.stdout.write('\n');
		};

		const onKeypress = (character, key = {}) => {
			if (key.ctrl && key.name === 'c') {
				cleanup();
				reject(new Error('Cancelled.'));
				return;
			}
			if (key.name === 'return' || key.name === 'enter') {
				cleanup();
				resolve(value);
				return;
			}
			if (key.name === 'backspace' || key.name === 'delete') {
				const characters = Array.from(value);
				characters.pop();
				value = characters.join('');
				process.stdout.write('\b \b');
				return;
			}
			if (typeof character === 'string' && character.length > 0 && !key.ctrl && !key.meta) {
				value += character;
				process.stdout.write(secret ? '*' : character);
			}
		};

		process.stdin.on('keypress', onKeypress);
	});
}

async function askVisible(question) {
	return (await prompt(question)).trim();
}

async function askSecret(question) {
	return prompt(question, {
		secret: true
	});
}

async function askNewPassphrase() {
	const password = await askSecret('Create passphrase (12+ characters): ');
	if (password.length < 12) {
		throw new Error('Passphrase must be at least 12 characters. Use a longer phrase.');
	}
	const confirm = await askSecret('Confirm passphrase: ');
	if (password !== confirm) throw new Error('The passphrases did not match.');
	return password;
}

function deriveWrappingKey(password, salt, iterations = KDF_ITERATIONS) {
	return pbkdf2Sync(password, salt, iterations, KEY_BYTES, 'sha256');
}

function createKeyRecord(password, galleryKey) {
	const salt = randomBytes(SALT_BYTES);
	const iv = randomBytes(IV_BYTES);
	const wrappingKey = deriveWrappingKey(password, salt);
	const cipher = createCipheriv('aes-256-gcm', wrappingKey, iv);
	const ciphertext = Buffer.concat([cipher.update(galleryKey), cipher.final()]);
	const tag = cipher.getAuthTag();

	return {
		version: VERSION,
		kdf: 'PBKDF2-SHA-256',
		iterations: KDF_ITERATIONS,
		cipher: 'AES-256-GCM',
		salt: salt.toString('base64'),
		iv: iv.toString('base64'),
		wrappedKey: Buffer.concat([ciphertext, tag]).toString('base64'),
	};
}

function unlockGalleryKey(record, password) {
	if (record.version !== VERSION || record.kdf !== 'PBKDF2-SHA-256' || record.cipher !== 'AES-256-GCM') {
		throw new Error('Unsupported key record format.');
	}
	const salt = Buffer.from(record.salt, 'base64');
	const iv = Buffer.from(record.iv, 'base64');
	const wrapped = Buffer.from(record.wrappedKey, 'base64');
	const iterations = Number(record.iterations);
	if (!Number.isInteger(iterations) || iterations < 100_000 || iterations > 2_000_000) {
		throw new Error('Invalid password-derivation settings.');
	}
	if (salt.length !== SALT_BYTES || iv.length !== IV_BYTES || wrapped.length !== KEY_BYTES + 16) {
		throw new Error('Invalid key record.');
	}
	const wrappingKey = deriveWrappingKey(password, salt, iterations);
	const decipher = createDecipheriv('aes-256-gcm', wrappingKey, iv);
	decipher.setAuthTag(wrapped.subarray(wrapped.length - 16));
	return Buffer.concat([
		decipher.update(wrapped.subarray(0, wrapped.length - 16)),
		decipher.final(),
	]);
}

async function collectFiles(directory, outputDirectory) {
	const results = [];
	const outputResolved = path.resolve(outputDirectory);
	async function visit(current) {
		const entries = await readdir(current, {
			withFileTypes: true
		});
		entries.sort((a, b) => a.name.localeCompare(b.name, 'en', {
			numeric: true,
			sensitivity: 'base'
		}));
		for (const entry of entries) {
			const full = path.join(current, entry.name);
			const resolved = path.resolve(full);
			if (resolved === outputResolved || resolved.startsWith(`${outputResolved}${path.sep}`)) continue;
			if (entry.isDirectory()) {
				await visit(full);
			} else if (entry.isFile()) {
				results.push(full);
			}
		}
	}
	await visit(directory);
	return results;
}

async function detectMime(filePath) {
	const handle = await import('node:fs/promises').then((m) => m.open(filePath, 'r'));
	try {
		const buffer = Buffer.alloc(32);
		const {
			bytesRead
		} = await handle.read(buffer, 0, buffer.length, 0);
		const b = buffer.subarray(0, bytesRead);

		if (b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'image/jpeg';
		if (b.length >= 8 && b.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]))) return 'image/png';
		if (b.length >= 6 && (b.subarray(0, 6).toString('ascii') === 'GIF87a' || b.subarray(0, 6).toString('ascii') === 'GIF89a')) return 'image/gif';
		if (b.length >= 12 && b.subarray(0, 4).toString('ascii') === 'RIFF' && b.subarray(8, 12).toString('ascii') === 'WEBP') return 'image/webp';
		if (b.length >= 12 && b.subarray(4, 8).toString('ascii') === 'ftyp' && /^(avif|avis)$/.test(b.subarray(8, 12).toString('ascii'))) return 'image/avif';
		if (b.length >= 2 && b.subarray(0, 2).toString('ascii') === 'BM') return 'image/bmp';
		return null;
	} finally {
		await handle.close();
	}
}

async function encryptOne(sourcePath, destinationPath, galleryKey, mime) {
	const original = await readFile(sourcePath);
	const payload = Buffer.concat([Buffer.from(`${mime}\n`, 'utf8'), original]);
	const iv = randomBytes(IV_BYTES);
	const cipher = createCipheriv('aes-256-gcm', galleryKey, iv);
	const ciphertext = Buffer.concat([cipher.update(payload), cipher.final(), cipher.getAuthTag()]);
	const packed = Buffer.concat([HEADER, iv, ciphertext]);
	await writeFile(destinationPath, packed, {
		flag: 'wx'
	});
}

async function ensureOutputCanBeReplaced(outputDirectory) {
	try {
		const entries = await readdir(outputDirectory);
		const extras = entries.filter((name) => name !== '.gitkeep');
		if (extras.length > 0) {
			throw new Error(`Output directory already contains files: ${outputDirectory}\nChoose an empty folder or move its contents first.`);
		}
		await rm(outputDirectory, {
			recursive: true,
			force: true
		});
	} catch (error) {
		if (error.code !== 'ENOENT') throw error;
	}
}

async function encryptCommand(args) {
	const inputDirectory = path.resolve(args.input || './photos');
	const outputDirectory = path.resolve(args.output || './vault');
	const inputInfo = await stat(inputDirectory).catch(() => null);
	if (!inputInfo?.isDirectory()) {
		throw new Error(`Input folder not found: ${inputDirectory}\nExample: node tools/encrypt-gallery.mjs encrypt --input ./photos --output ./vault`);
	}

	const allFiles = await collectFiles(inputDirectory, outputDirectory);
	const supported = [];
	let skipped = 0;
	for (const file of allFiles) {
		const mime = await detectMime(file);
		if (mime && MIME_TYPES.has(mime)) supported.push({
			file,
			mime
		});
		else skipped += 1;
	}

	if (supported.length === 0) {
		throw new Error('No supported images found. Supported formats: JPEG, PNG, GIF, WebP, AVIF, and BMP.');
	}
	if (supported.length > 99_999) {
		throw new Error('This starter supports up to 99,999 photos per gallery.');
	}

	console.log(`\nFound ${supported.length} supported images${skipped ? `; skipping ${skipped} other files` : ''}.`);
	const password = await askNewPassphrase();
	const galleryKey = randomBytes(KEY_BYTES);
	const keyRecord = createKeyRecord(password, galleryKey);

	const parent = path.dirname(outputDirectory);
	await mkdir(parent, {
		recursive: true
	});
	const staging = `${outputDirectory}.staging-${process.pid}-${Date.now()}`;
	await rm(staging, {
		recursive: true,
		force: true
	});
	await mkdir(path.join(staging, 'photos'), {
		recursive: true
	});


	try {
		for (let i = 0; i < supported.length; i += 1) {
			const {
				file,
				mime
			} = supported[i];
			const numbered = String(i + 1).padStart(IMAGE_DIGITS, '0');
			const filename = `${IMAGE_PREFIX}${numbered}${IMAGE_EXTENSION}`;
			await encryptOne(file, path.join(staging, 'photos', filename), galleryKey, mime);
			const percent = Math.floor(((i + 1) / supported.length) * 100);
			process.stdout.write(`\rEncrypting ${i + 1}/${supported.length} (${percent}%)`);
		}
		process.stdout.write('\n');

		const config = {
			version: VERSION,
			format: 'PW01',
			cipher: 'AES-256-GCM',
			kdf: 'PBKDF2-SHA-256',
			fileCount: supported.length,
			photoDirectory: 'photos',
			filePrefix: IMAGE_PREFIX,
			fileDigits: IMAGE_DIGITS,
			fileExtension: IMAGE_EXTENSION,
		};
		await writeFile(path.join(staging, 'config.json'), `${JSON.stringify(config, null, 2)}\n`, {
			flag: 'wx'
		});
		await writeFile(path.join(staging, 'key.json'), `${JSON.stringify(keyRecord, null, 2)}\n`, {
			flag: 'wx'
		});

		await ensureOutputCanBeReplaced(outputDirectory);
		await rename(staging, outputDirectory);
	} catch (error) {
		await rm(staging, {
			recursive: true,
			force: true
		});
		throw error;
	}

	console.log(`\nDone. Encrypted ${supported.length} images into: ${outputDirectory}`);
}

async function main() {
	const args = parseArgs(process.argv.slice(2));
	const command = args._[0];
	if (command === 'encrypt') {
		await encryptCommand(args);
	} else {
		console.log(`Photo wall vault tool (Node.js 18+)

Commands:
  node tools/encrypt-gallery.mjs encrypt --input ./photos --output ./vault

The encrypt command scans folders recursively and batch-encrypts supported images,
then creates one encrypted master-key record for the shared passphrase.
`);
		process.exitCode = command ? 1 : 0;
	}
}

main().catch((error) => {
	console.error(`\nError: ${error.message}`);
	process.exitCode = 1;
});