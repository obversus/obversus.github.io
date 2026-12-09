'use strict';

const VAULT_PATH = './vault';
const MAX_PARALLEL_DECRYPTIONS = 4;
const SELECTION_SIZE = 50;
const PHOTO_HEADER = 'PW01';
const ALLOWED_MIME_TYPES = new Set([
	'image/jpeg',
	'image/png',
	'image/gif',
	'image/webp',
	'image/avif',
	'image/bmp',
]);

const elements = {
	loginPanel: document.querySelector('#login-panel'),
	loginForm: document.querySelector('#login-form'),
	password: document.querySelector('#password-input'),
	unlockButton: document.querySelector('#unlock-button'),
	loginStatus: document.querySelector('#login-status'),
	galleryPanel: document.querySelector('#gallery-panel'),
	galleryProgress: document.querySelector('#gallery-progress'),
	photoGrid: document.querySelector('#photo-grid'),
	reselectButton: document.querySelector('#reselect-button'),
	lockButton: document.querySelector('#lock-button'),
};

let galleryConfig = null;
let galleryKey = null;
let observer = null;
let queue = [];
let activeJobs = 0;
let completedCount = 0;
let failedCount = 0;
let batchSize = 0;
let objectUrls = new Set();
let sessionId = 0;

function setLoginStatus(message, isError = true) {
	elements.loginStatus.textContent = message;
	elements.loginStatus.style.color = isError ? '#ccc' : '#999';
}

function setProgress() {
	if (!galleryConfig || !elements.galleryProgress) return;
	const total = batchSize || Math.min(SELECTION_SIZE, galleryConfig.fileCount);
	const done = completedCount + failedCount;
	const suffix = failedCount ? ` · ${failedCount} failed` : '';
	elements.galleryProgress.textContent = `${completedCount} of ${total} selected photos decrypted${suffix}`;
	if (done === total && failedCount === 0) {
		elements.galleryProgress.textContent = `All ${total} selected photos decrypted`;
	}
}

function bytesFromBase64(value) {
	const binary = atob(value);
	const bytes = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
	return bytes;
}

function validateKeyRecord(record) {
	if (!record || record.version !== 1 || record.kdf !== 'PBKDF2-SHA-256' || record.cipher !== 'AES-256-GCM') {
		throw new Error('Invalid key record');
	}
	if (!Number.isInteger(record.iterations) || record.iterations < 100_000 || record.iterations > 2_000_000) {
		throw new Error('Invalid password derivation settings');
	}
}

async function unlockDataKey(password) {
	const response = await fetch(`${VAULT_PATH}/key.json`, {
		cache: 'no-store'
	});
	if (!response.ok) throw new Error('Unable to unlock');

	const keyRecord = await response.json();
	validateKeyRecord(keyRecord);
	const salt = bytesFromBase64(keyRecord.salt);
	const iv = bytesFromBase64(keyRecord.iv);
	const wrappedKey = bytesFromBase64(keyRecord.wrappedKey);
	if (salt.length !== 16 || iv.length !== 12 || wrappedKey.length !== 48) {
		throw new Error('Invalid key record');
	}

	const passwordMaterial = await crypto.subtle.importKey(
		'raw',
		new TextEncoder().encode(password),
		'PBKDF2',
		false,
		['deriveKey'],
	);

	const wrappingKey = await crypto.subtle.deriveKey({
			name: 'PBKDF2',
			salt,
			iterations: keyRecord.iterations,
			hash: 'SHA-256',
		},
		passwordMaterial, {
			name: 'AES-GCM',
			length: 256
		},
		false,
		['decrypt'],
	);

	const rawGalleryKey = await crypto.subtle.decrypt({
			name: 'AES-GCM',
			iv,
			tagLength: 128
		},
		wrappingKey,
		wrappedKey,
	);

	return crypto.subtle.importKey(
		'raw',
		rawGalleryKey, {
			name: 'AES-GCM'
		},
		false,
		['decrypt'],
	);
}

function secureRandomInt(maxExclusive) {
	if (!Number.isInteger(maxExclusive) || maxExclusive < 1 || maxExclusive > 0x1_0000_0000) {
		throw new RangeError('Invalid random range');
	}

	const range = 0x1_0000_0000;
	const limit = range - (range % maxExclusive);
	const value = new Uint32Array(1);
	do {
		crypto.getRandomValues(value);
	} while (value[0] >= limit);
	return value[0] % maxExclusive;
}

function shuffledIndices(count) {
	const indices = Array.from({
		length: count
	}, (_, offset) => offset + 1);
	for (let i = indices.length - 1; i > 0; i -= 1) {
		const j = secureRandomInt(i + 1);
		[indices[i], indices[j]] = [indices[j], indices[i]];
	}
	return indices;
}

function makePhotoCard(index) {
	const figure = document.createElement('figure');
	figure.className = 'photo-card is-loading';
	figure.dataset.index = String(index);

	const image = document.createElement('img');
	image.alt = `Photo ${index}`;
	image.decoding = 'async';
	image.loading = 'lazy';
	image.draggable = false;
	image.addEventListener('load', () => {
		if (image.naturalWidth > image.naturalHeight) {
			figure.classList.add('landscape');
		}
	}, {
		once: true
	});

	figure.append(image);
	return {
		figure,
		image,
		index,
		state: 'waiting'
	};
}

function updateQueue() {
	while (galleryKey && activeJobs < MAX_PARALLEL_DECRYPTIONS && queue.length > 0) {
		const item = queue.shift();
		if (item.state !== 'queued') continue;
		item.state = 'loading';
		activeJobs += 1;
		loadAndDecrypt(item).finally(() => {
			activeJobs -= 1;
			updateQueue();
		});
	}
}

function enqueuePhoto(item) {
	if (!galleryKey || item.state !== 'waiting') return;
	item.state = 'queued';
	queue.push(item);
	updateQueue();
}

async function loadAndDecrypt(item) {
	const thisSession = sessionId;
	try {
		const number = String(item.index).padStart(galleryConfig.fileDigits, '0');
		const filename = `${galleryConfig.filePrefix}${number}${galleryConfig.fileExtension}`;
		const url = `${VAULT_PATH}/${galleryConfig.photoDirectory}/${filename}`;
		const response = await fetch(url, {
			cache: 'force-cache'
		});
		if (!response.ok) throw new Error(`Photo request failed (${response.status})`);

		const packed = new Uint8Array(await response.arrayBuffer());
		if (packed.length < 4 + 12 + 16) throw new Error('Encrypted file is too short');
		const header = new TextDecoder().decode(packed.subarray(0, 4));
		if (header !== PHOTO_HEADER) throw new Error('Unrecognized encrypted image');

		const iv = packed.subarray(4, 16);
		const ciphertext = packed.subarray(16);
		const plaintextBuffer = await crypto.subtle.decrypt({
				name: 'AES-GCM',
				iv,
				tagLength: 128
			},
			galleryKey,
			ciphertext,
		);

		const plaintext = new Uint8Array(plaintextBuffer);
		const separator = plaintext.indexOf(10);
		if (separator <= 0) throw new Error('Invalid decrypted image payload');
		const mime = new TextDecoder().decode(plaintext.subarray(0, separator));
		if (!ALLOWED_MIME_TYPES.has(mime)) throw new Error('Unsupported image type');

		if (thisSession !== sessionId || !galleryKey) return;
		const imageBytes = plaintext.subarray(separator + 1);
		const blob = new Blob([imageBytes], {
			type: mime
		});
		const objectUrl = URL.createObjectURL(blob);
		objectUrls.add(objectUrl);
		item.image.src = objectUrl;
		item.state = 'loaded';
		item.figure.classList.remove('is-loading');
		item.figure.classList.add('is-loaded');
		completedCount += 1;
	} catch (error) {
		if (thisSession !== sessionId) return;
		item.state = 'error';
		item.figure.classList.remove('is-loading');
		item.figure.classList.add('is-error');
		item.figure.replaceChildren(document.createTextNode(`Photo ${item.index} could not be decrypted.`));
		failedCount += 1;
		console.warn(`Photo ${item.index} could not be loaded:`, error);
	}
	setProgress();
}

function clearCurrentBatch() {
	sessionId += 1;
	queue = [];
	if (observer) {
		observer.disconnect();
		observer = null;
	}
	for (const url of objectUrls) URL.revokeObjectURL(url);
	objectUrls.clear();
	elements.photoGrid.replaceChildren();
}

function buildGallery() {
	clearCurrentBatch();
	completedCount = 0;
	failedCount = 0;
	batchSize = Math.min(SELECTION_SIZE, galleryConfig.fileCount);
	setProgress();

	const selectedIndices = shuffledIndices(galleryConfig.fileCount).slice(0, batchSize);
	const fragment = document.createDocumentFragment();
	const items = selectedIndices.map((index) => makePhotoCard(index));
	const itemByFigure = new Map(items.map((item) => [item.figure, item]));
	for (const item of items) fragment.append(item.figure);
	elements.photoGrid.append(fragment);

	if ('IntersectionObserver' in window) {
		observer = new IntersectionObserver((entries) => {
			for (const entry of entries) {
				if (entry.isIntersecting) {
					observer.unobserve(entry.target);
					const item = itemByFigure.get(entry.target);
					if (item) enqueuePhoto(item);
				}
			}
		}, {
			rootMargin: '900px 0px'
		});
		for (const item of items) observer.observe(item.figure);
	} else {
		for (const item of items) enqueuePhoto(item);
	}

	for (const item of items.slice(0, 8)) {
		if (observer) observer.unobserve(item.figure);
		enqueuePhoto(item);
	}
}

async function loadConfig() {
	const response = await fetch(`${VAULT_PATH}/config.json`, {
		cache: 'no-store'
	});
	if (!response.ok) throw new Error('Vault configuration is missing.');
	const config = await response.json();
	if (
		config.version !== 1 ||
		config.format !== PHOTO_HEADER ||
		config.cipher !== 'AES-256-GCM' ||
		!Number.isInteger(config.fileCount) || config.fileCount < 1 || config.fileCount > 99_999 ||
		config.photoDirectory !== 'photos' ||
		config.filePrefix !== 'img-' ||
		config.fileDigits !== 5 ||
		config.fileExtension !== '.jpg'
	) {
		throw new Error('The vault configuration is invalid or uses an unsupported format.');
	}
	return config;
}

async function showGallery() {
	elements.loginPanel.classList.add('is-leaving');
	await new Promise((resolve) => window.setTimeout(resolve, 230));
	elements.loginPanel.hidden = true;
	elements.galleryPanel.hidden = false;
	requestAnimationFrame(() => elements.galleryPanel.classList.add('is-entering'));
	buildGallery();
}

function clearDecryptedContent() {
	clearCurrentBatch();
	galleryKey = null;
	batchSize = 0;
}

function lockGallery() {
	clearDecryptedContent();
	elements.galleryPanel.classList.remove('is-entering');
	elements.galleryPanel.hidden = true;
	elements.loginPanel.hidden = false;
	elements.loginPanel.classList.remove('is-leaving');
	elements.password.value = '';
	elements.galleryProgress.textContent = 'Gallery locked';
	setLoginStatus('');
	elements.password.focus();
}

elements.loginForm.addEventListener('submit', async (event) => {
	event.preventDefault();
	if (!galleryConfig || elements.unlockButton.disabled) return;

	const password = elements.password.value;
	const attemptStartedAt = Date.now();

	elements.unlockButton.disabled = true;
	setLoginStatus('');
	try {
		galleryKey = await unlockDataKey(password);
		elements.password.value = '';
		setLoginStatus('');
		await showGallery();
	} catch (error) {
		galleryKey = null;
		console.warn('Gallery unlock failed:', error);
		const remainingDelay = Math.max(0, 3000 - (Date.now() - attemptStartedAt));
		await new Promise((resolve) => window.setTimeout(resolve, remainingDelay));
		setLoginStatus('Wrong password.');
		elements.password.select();
	} finally {
		elements.unlockButton.disabled = false;
	}
});

elements.reselectButton.addEventListener('click', () => {
	if (!galleryKey) return;
	buildGallery();
	window.scrollTo({
		top: 0,
		behavior: 'instant' in document.documentElement.style ? 'instant' : 'auto'
	});
});

elements.lockButton.addEventListener('click', lockGallery);

(async function initialize() {
	if (!window.isSecureContext || !crypto?.subtle) {
		setLoginStatus('Open this site over HTTPS or localhost to use browser cryptography.');
		elements.unlockButton.disabled = true;
		return;
	}
	try {
		galleryConfig = await loadConfig();
		setLoginStatus('');
	} catch (error) {
		console.error(error);
		setLoginStatus('Gallery is not initialized yet. Run the terminal encryption tool first.');
		elements.unlockButton.disabled = true;
	}
})();

window.addEventListener('pagehide', clearDecryptedContent);