let activeCircleId = null;
let cachedCircles = [];
let shouldAutoScroll = true;
let activeSafetyTarget = null;
let messageRequestSeq = 0;
let renderedMessageSeq = 0;
let attachments = new Map(); // the active Circle's attachments, by manifest envelope_id
let attachmentStorage = null;
let pendingFile = null; // the open "send a file" panel: { circleId, file, xhr }

function setFeedback(text, isError = false) {
    const el = document.getElementById('circle-feedback');
    if (!el) return;
    el.textContent = text;
    el.className = isError ? 'feedback feedback-error' : 'feedback feedback-ok';
}

function scrollToBottom() {
    const feed = document.getElementById('message-feed');
    if (feed && shouldAutoScroll) {
        feed.scrollTop = feed.scrollHeight;
    }
}

function shortId(id) {
    if (!id) return '—';
    return id.length > 10 ? id.slice(0, 10) + '…' : id;
}

function showQrBox(title, uri, qrDataUri) {
    const box = document.getElementById('invite-box');
    const titleEl = document.getElementById('invite-box-title');
    const out = document.getElementById('invite-uri-output');
    const img = document.getElementById('invite-qr-img');
    if (!box || !out) return;

    titleEl.textContent = title;
    out.value = uri;
    if (qrDataUri && img) {
        img.src = qrDataUri;
        img.classList.remove('hidden');
    } else if (img) {
        img.classList.add('hidden');
    }
    box.classList.remove('hidden');
}

function renderCircles() {
    const list = document.getElementById('circle-list');
    if (!list) return;
    list.textContent = '';

    if (cachedCircles.length === 0) {
        const empty = document.createElement('div');
        empty.className = 'muted';
        empty.textContent = 'No Circles yet.';
        list.appendChild(empty);
        return;
    }

    for (const item of cachedCircles) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = item.circle_id === activeCircleId ? 'circle-item active' : 'circle-item';

        const nameEl = document.createElement('span');
        nameEl.className = 'circle-item-name';
        nameEl.textContent = item.name;

        const metaEl = document.createElement('span');
        metaEl.className = 'circle-item-meta';
        const activeCount = (item.members || []).filter((m) => m.status === 'active').length;
        metaEl.textContent = `E${item.current_epoch} · ${activeCount}`;

        btn.appendChild(nameEl);
        btn.appendChild(metaEl);
        btn.addEventListener('click', () => selectCircle(item.circle_id));
        list.appendChild(btn);
    }
}

function renderMembersPanel(circle) {
    const panel = document.getElementById('members-panel');
    if (!panel) return;
    panel.textContent = '';

    if (!circle) return;

    const title = document.createElement('div');
    title.className = 'members-title';
    title.textContent = `MEMBERS (${circle.members.length}) — POLICY: ${circle.trust_policy.toUpperCase()}`;
    panel.appendChild(title);

    for (const m of circle.members) {
        const row = document.createElement('div');
        row.className = m.status === 'evicted' ? 'member-row evicted' : 'member-row';

        const info = document.createElement('div');
        info.className = 'member-info';
        const vouchedText = m.vouched_by === m.peer_id ? 'founder' : `vouched by ${shortId(m.vouched_by)}`;
        const verTag = m.verified ? ' · ✓ VERIFIED' : '';
        info.textContent = `${m.display_name} [${m.role}] · ${m.status} · E${m.joined_epoch} · ${vouchedText}${verTag}`;
        row.appendChild(info);

        if (m.status === 'active') {
            const actions = document.createElement('div');
            actions.className = 'member-actions';

            const safetyBtn = document.createElement('button');
            safetyBtn.type = 'button';
            safetyBtn.className = 'mini-btn';
            safetyBtn.textContent = m.verified ? 'Verified' : 'Safety #';
            safetyBtn.addEventListener('click', () => openSafetyNumber(circle.circle_id, m));
            actions.appendChild(safetyBtn);

            const introBtn = document.createElement('button');
            introBtn.type = 'button';
            introBtn.className = 'mini-btn';
            introBtn.textContent = 'Bridge Intro';
            introBtn.addEventListener('click', () => issueBridgeIntro(circle.circle_id, m));
            actions.appendChild(introBtn);

            if (m.role !== 'steward') {
                const evictBtn = document.createElement('button');
                evictBtn.type = 'button';
                evictBtn.className = 'evict-btn';
                evictBtn.textContent = 'Evict';
                evictBtn.addEventListener('click', () => evictMember(circle.circle_id, m.peer_id));
                actions.appendChild(evictBtn);
            }

            row.appendChild(actions);
        }

        panel.appendChild(row);
    }
}

async function openSafetyNumber(circleId, member) {
    try {
        const res = await fetch(
            `/circles/${encodeURIComponent(circleId)}/members/${encodeURIComponent(member.peer_id)}/safety-number`
        );
        if (!res.ok) {
            setFeedback(await res.text(), true);
            return;
        }
        const data = await res.json();
        activeSafetyTarget = { circleId, peerId: member.peer_id, verified: data.verified };

        document.getElementById('safety-box-title').textContent =
            `SAFETY NUMBER WITH ${member.display_name.toUpperCase()} (${data.verified ? 'VERIFIED' : 'UNVERIFIED'})`;
        document.getElementById('safety-number-output').textContent = data.safety_number;
        document.getElementById('safety-qr-img').src = data.qr_svg_data_uri;
        document.getElementById('toggle-verified-btn').textContent = data.verified
            ? 'Unmark Verified'
            : 'Mark Verified';
        document.getElementById('safety-box').classList.remove('hidden');
    } catch (e) {
        setFeedback(`Failed to compute safety number: ${e}`, true);
    }
}

async function issueBridgeIntro(circleId, member) {
    try {
        const res = await fetch('/bridges/introduction', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                source_circle_id: circleId,
                introduced_peer_id: member.peer_id,
                note: `Trusted member from Circle`,
                ttl_secs: 86400 * 7,
            }),
        });
        if (!res.ok) {
            setFeedback(await res.text(), true);
            return;
        }
        const data = await res.json();
        showQrBox(
            `CROSS-CIRCLE VOUCHED INTRODUCTION FOR ${member.display_name.toUpperCase()}:`,
            data.intro_uri,
            data.qr_svg_data_uri
        );
        setFeedback(`Issued signed Bridge Introduction for ${member.display_name}.`);
    } catch (e) {
        setFeedback(`Failed to issue introduction: ${e}`, true);
    }
}

// Only touch the DOM when the text differs, so refreshes keep the user's text selection.
function setText(el, text) {
    if (el.textContent !== text) el.textContent = text;
}

function createEmptyFeedRow() {
    const empty = document.createElement('div');
    empty.className = 'message muted';
    empty.dataset.emptyState = 'true';
    const sys = document.createElement('span');
    sys.className = 'user';
    sys.textContent = 'CIRCLE';
    const txt = document.createElement('span');
    txt.className = 'text';
    txt.textContent = 'No messages in this Circle yet. Messages are encrypted with hybrid PQ MLS and synced on a steady cover-traffic cadence.';
    empty.appendChild(sys);
    empty.appendChild(txt);
    return empty;
}

function createMessageRow(envelopeId) {
    const row = document.createElement('div');
    row.className = 'message';
    row.dataset.envelopeId = envelopeId;

    const user = document.createElement('span');
    user.className = 'user';
    const ts = document.createElement('span');
    ts.className = 'timestamp';
    const body = document.createElement('div');
    body.className = 'text';

    row.appendChild(user);
    row.appendChild(ts);
    row.appendChild(body);
    return row;
}

function updateMessageRow(row, msg) {
    const attachment = attachments.get(msg.envelope_id);
    row.classList.toggle('is-bridged', msg.content.startsWith('[BRIDGE'));

    const user = row.querySelector('.user');
    setText(user, msg.author_name);
    user.title = `Peer ID: ${msg.author_peer_id}`;
    setText(row.querySelector('.timestamp'), `[E${msg.epoch}] ${msg.client_timestamp}`);

    // An attachment's message text only tells older versions to update, so show the caption
    const text = row.querySelector('.text');
    const caption = attachment ? attachment.caption : msg.content;
    setText(text, caption ? `🔒 ${caption}` : '');
    text.classList.toggle('hidden', !caption);

    if (attachment) syncAttachmentCard(row, msg, attachment);
    syncBridgeSelect(row, msg);
}

// Add, update, or remove a row's "Bridge →" select to match the current set of Circles.
function syncBridgeSelect(row, msg) {
    let select = row.querySelector('.bridge-select');
    if (!msg.shareable || cachedCircles.length < 2) {
        if (select) select.remove();
        return;
    }

    if (!select) {
        select = document.createElement('select');
        select.className = 'bridge-select';
        select.addEventListener('change', async () => {
            const targetId = select.value;
            if (!targetId) return;
            select.value = '';
            await bridgeMessage(activeCircleId, row.dataset.envelopeId, targetId);
        });
        row.appendChild(select);
    }

    const wanted = [['', 'Bridge →']];
    for (const c of cachedCircles) {
        if (c.circle_id !== activeCircleId) wanted.push([c.circle_id, c.name]);
    }
    const unchanged = select.options.length === wanted.length
        && wanted.every(([value, label], i) =>
            select.options[i].value === value && select.options[i].textContent === label);
    if (unchanged) return;

    select.textContent = '';
    for (const [value, label] of wanted) {
        const opt = document.createElement('option');
        opt.value = value;
        opt.textContent = label;
        select.appendChild(opt);
    }
}

function formatSize(bytes) {
    if (bytes < 1024) return `${bytes} bytes`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function attachmentUrl(circleId, envelopeId, action = '') {
    return `/circles/${encodeURIComponent(circleId)}/attachments/${encodeURIComponent(envelopeId)}${action}`;
}

function addElement(parent, tag, className) {
    const el = document.createElement(tag);
    el.className = className;
    parent.appendChild(el);
    return el;
}

// Each card keeps the same elements for its whole life; updates only change text and visibility.
function createAttachmentCard(circleId, envelopeId) {
    const root = document.createElement('div');
    root.className = 'attachment';
    const card = { root, circleId, envelopeId, state: '', own: false, media: 'none', busy: false };

    card.name = addElement(root, 'div', 'attachment-name');
    card.meta = addElement(root, 'div', 'attachment-meta');
    card.player = addElement(root, 'div', 'attachment-media hidden');
    card.progress = addElement(root, 'progress', 'attachment-progress hidden');
    card.status = addElement(root, 'div', 'attachment-status');
    card.error = addElement(root, 'div', 'attachment-status feedback-error hidden');
    card.error.setAttribute('role', 'alert');

    const actions = addElement(root, 'div', 'attachment-actions');
    const button = (onClick) => {
        const el = addElement(actions, 'button', 'mini-btn hidden');
        el.type = 'button';
        el.addEventListener('click', onClick);
        return el;
    };
    card.download = button(() => attachmentAction(card, 'POST', '/download'));
    card.pause = button(() => attachmentAction(card, 'POST', '/pause'));
    card.pause.textContent = 'Pause';
    card.save = addElement(actions, 'a', 'mini-btn hidden');
    card.save.textContent = 'Save';
    card.save.href = attachmentUrl(circleId, envelopeId, '/content?download=1');
    card.save.download = '';
    card.remove = button(() => {
        if (card.state === 'ready') {
            let question = 'Removes the file from this device. Other members keep their copies.';
            if (card.own) question += ' If nobody has downloaded it yet, it will be gone for everyone.';
            if (!window.confirm(question)) return;
        }
        attachmentAction(card, 'DELETE');
    });
    return card;
}

function showCardError(card, message) {
    setText(card.error, message);
    card.error.classList.toggle('hidden', !message);
}

async function attachmentAction(card, method, action) {
    if (card.busy) return;
    card.busy = true;
    showCardError(card, '');
    try {
        const res = await fetch(attachmentUrl(card.circleId, card.envelopeId, action), {
            method,
            headers: { 'X-Hearth-Request': '1' },
        });
        if (!res.ok) showCardError(card, await res.text());
    } catch (e) {
        showCardError(card, `Request failed: ${e}`);
    }
    card.busy = false;
    await refreshActiveMessages();
}

const DOWNLOAD_LABELS = {
    remote: 'Download',
    paused: 'Resume',
    failed: 'Retry',
    unavailable: 'Retry',
    deleted: 'Download again',
};

function attachmentStatusText(msg, att) {
    const percent = Math.floor((att.bytes_present / att.size) * 100);
    const before = `From ${msg.author_name} · ${formatSize(att.size)}. Stored on this device until you delete it. Only open files from people you trust.`;
    switch (att.state) {
        case 'remote': return before;
        case 'queued':
            return att.chunks_present === 0
                ? 'Waiting for a member who has this file'
                : `Waiting for a member who has the rest of this file (${percent}% here)`;
        case 'downloading':
            return `Downloading… ${formatSize(att.bytes_present)} of ${formatSize(att.size)} (${percent}%)`;
        case 'paused': return `Paused at ${percent}%`;
        case 'failed': return 'Failed: the data did not match the file that was announced, so it was removed.';
        case 'unavailable': return 'No reachable member has this file';
        case 'deleted': return `Deleted from this device. ${before}`;
        case 'ready': return att.purpose === 'own' ? 'Available while you are online' : '';
        default: return '';
    }
}

const attachmentCards = new WeakMap(); // feed row -> card

function syncAttachmentCard(row, msg, att) {
    let card = attachmentCards.get(row);
    if (!card) {
        card = createAttachmentCard(msg.circle_id, msg.envelope_id);
        attachmentCards.set(row, card);
        row.querySelector('.text').after(card.root);
    }

    setText(card.name, `📎 ${att.name}`);
    setText(card.meta, `${formatSize(att.size)} · ${att.mime} (sender's claim)`);
    setText(card.status, attachmentStatusText(msg, att));

    const active = ['queued', 'downloading', 'paused'].includes(att.state);
    card.progress.classList.toggle('hidden', !active);
    if (active) {
        card.progress.max = att.size;
        card.progress.value = att.bytes_present;
    }

    if (att.state !== card.state) {
        // The last error was about the previous state
        showCardError(card, '');
        card.state = att.state;
        card.root.dataset.state = att.state;
        const downloadLabel = DOWNLOAD_LABELS[att.state];
        if (downloadLabel) card.download.textContent = downloadLabel;
        card.download.classList.toggle('hidden', !downloadLabel);
        card.pause.classList.toggle('hidden', !['queued', 'downloading'].includes(att.state));
        card.save.classList.toggle('hidden', att.state !== 'ready');
        card.remove.textContent = active ? 'Cancel' : 'Delete';
        card.remove.classList.toggle('hidden', !active && att.state !== 'ready');
    }
    card.own = att.purpose === 'own';

    if (att.state !== 'ready') {
        removeAttachmentMedia(card);
    } else if (card.media === 'none') {
        showAttachmentMedia(card, att.name);
    }
}

// Runs once per download. The element then stays until the file is deleted, and its src is never
// set again, so refreshes cannot interrupt playback.
async function showAttachmentMedia(card, name) {
    const attempt = {};
    card.media = attempt;
    const url = attachmentUrl(card.circleId, card.envelopeId, '/content');
    let type = null;
    try {
        // The node decides the type from the file itself; the sender's claim is not used
        const res = await fetch(url, { method: 'HEAD' });
        if (res.ok) type = res.headers.get('Content-Type') || '';
    } catch (_) {
        // Tried again on the next refresh
    }
    if (card.media !== attempt) return; // deleted meanwhile
    if (type === null) {
        card.media = 'none';
        return;
    }
    card.media = 'shown';

    const kind = type.split('/')[0];
    if (!['video', 'audio', 'image'].includes(kind)) return;
    const media = document.createElement(kind === 'image' ? 'img' : kind);
    if (kind === 'image') {
        media.loading = 'lazy';
        media.alt = name;
    } else {
        media.controls = true;
        media.preload = 'metadata';
        media.setAttribute('aria-label', name);
    }
    media.addEventListener(kind === 'image' ? 'load' : 'loadedmetadata', scrollToBottom);
    media.addEventListener('error', () => {
        if (card.player.contains(media)) {
            showCardError(card, 'This browser cannot show this file. It may use an unsupported codec, or be damaged. You can still save it.');
        }
    });
    media.src = url;
    card.player.appendChild(media);
    card.player.classList.remove('hidden');
}

function removeAttachmentMedia(card) {
    card.media = 'none';
    const media = card.player.firstElementChild;
    if (!media) return;
    media.remove();
    card.player.classList.add('hidden');
    if (media.pause) media.pause();
    media.removeAttribute('src');
    if (media.load) media.load(); // drops what the browser has buffered
}

// --- Sending a file ---

const STRIPPABLE_IMAGE_NAMES = { 'image/jpeg': 'JPEG', 'image/png': 'PNG', 'image/webp': 'WebP' };

// The type of a still image whose metadata can be removed by re-encoding it, or null.
async function strippableImageType(file) {
    const head = new Uint8Array(await file.slice(0, 32).arrayBuffer());
    const ascii = (bytes, start, end) => String.fromCharCode(...bytes.subarray(start, end));
    if (head[0] === 0xff && head[1] === 0xd8 && head[2] === 0xff) return 'image/jpeg';
    if (ascii(head, 0, 4) === 'RIFF' && ascii(head, 8, 12) === 'WEBP') {
        const animated = ascii(head, 12, 16) === 'VP8X' && (head[20] & 0x02) !== 0;
        return animated ? null : 'image/webp';
    }
    if (ascii(head, 0, 8) !== '\x89PNG\r\n\x1a\n') return null;
    // An animated PNG has an acTL chunk before its image data
    let offset = 8;
    while (offset + 8 <= file.size) {
        const chunk = new Uint8Array(await file.slice(offset, offset + 8).arrayBuffer());
        const type = ascii(chunk, 4, 8);
        if (type === 'acTL') return null;
        if (type === 'IDAT') break;
        offset += 12 + new DataView(chunk.buffer).getUint32(0);
    }
    return 'image/png';
}

// Some privacy settings make canvases return random pixels, which would ruin the image.
function canvasIsReadable() {
    const canvas = document.createElement('canvas');
    canvas.width = canvas.height = 8;
    const ctx = canvas.getContext('2d');
    if (!ctx) return false;
    ctx.fillStyle = 'rgb(200, 100, 50)';
    ctx.fillRect(0, 0, 8, 8);
    const pixels = ctx.getImageData(0, 0, 8, 8).data;
    return [200, 100, 50, 255].every((want, i) => {
        for (let p = i; p < pixels.length; p += 4) {
            if (Math.abs(pixels[p] - want) > 8) return false;
        }
        return true;
    });
}

// Re-encode an image, which leaves out location, device, and other metadata. Throws rather than
// return the original. createImageBitmap applies the EXIF rotation and needs no blob: URL.
async function reencodeImage(file, type) {
    if (!canvasIsReadable()) throw new Error('this browser blocks reading images');
    const bitmap = await createImageBitmap(file);
    const canvas = document.createElement('canvas');
    canvas.width = bitmap.width;
    canvas.height = bitmap.height;
    const ctx = canvas.getContext('2d');
    if (!ctx) throw new Error('the image is too large for this browser');
    ctx.drawImage(bitmap, 0, 0);
    bitmap.close();
    const blob = await new Promise((resolve) => canvas.toBlob(resolve, type, 0.92));
    canvas.width = canvas.height = 0; // free the memory now
    if (!blob) throw new Error('the image is too large for this browser');
    return blob;
}

function setAttachStatus(text, isError = false) {
    const el = document.getElementById('attach-status');
    setText(el, text);
    el.className = isError ? 'feedback feedback-error' : 'feedback';
}

function setAttachProgress(value) {
    const bar = document.getElementById('attach-progress');
    bar.classList.toggle('hidden', value === null);
    bar.value = value || 0;
}

async function openAttachPanel(file) {
    const circle = cachedCircles.find((c) => c.circle_id === activeCircleId);
    if (!circle) return;
    const pending = { circleId: circle.circle_id, file, xhr: null };
    pendingFile = pending;

    document.getElementById('attach-title').textContent = `SEND A FILE TO ${circle.name}`;
    document.getElementById('attach-name-input').value = file.name;
    document.getElementById('attach-caption-input').value = '';
    document.getElementById('attach-original-input').checked = false;
    document.getElementById('attach-original-toggle').classList.add('hidden');
    document.getElementById('attach-send-btn').disabled = true;
    setAttachProgress(null);
    let info = formatSize(file.size);
    if (attachmentStorage) {
        const used = attachmentStorage.stored + attachmentStorage.reserved;
        info += ` · this Circle uses ${formatSize(used)} of ${formatSize(attachmentStorage.circle_cap_bytes)} on this device`;
    }
    setAttachStatus(info);
    document.getElementById('attach-panel').classList.remove('hidden');

    if (file.size === 0) {
        setAttachStatus('This file is empty.', true);
        return;
    }
    if (attachmentStorage && file.size > attachmentStorage.max_file_bytes) {
        setAttachStatus(`${formatSize(file.size)} is over the ${formatSize(attachmentStorage.max_file_bytes)} limit.`, true);
        return;
    }
    try {
        pending.imageType = await strippableImageType(file);
    } catch (e) {
        if (pendingFile === pending) setAttachStatus(`Cannot read this file: ${e}`, true);
        return;
    }
    if (pendingFile !== pending) return;
    if (pending.imageType) {
        document.getElementById('attach-original-label').textContent =
            `Send original (keeps hidden details such as location; otherwise the ${STRIPPABLE_IMAGE_NAMES[pending.imageType]} is re-encoded without them)`;
        document.getElementById('attach-original-toggle').classList.remove('hidden');
    }
    document.getElementById('attach-send-btn').disabled = false;
    document.getElementById('attach-name-input').focus();
}

function closeAttachPanel() {
    const pending = pendingFile;
    pendingFile = null;
    if (pending && pending.xhr) pending.xhr.abort(); // the node then deletes what it has stored
    document.getElementById('attach-panel').classList.add('hidden');
    document.getElementById('attach-file-input').value = '';
}

// fetch cannot report upload progress.
function uploadFile(pending, form) {
    return new Promise((resolve, reject) => {
        const xhr = new XMLHttpRequest();
        pending.xhr = xhr;
        xhr.open('POST', `/circles/${encodeURIComponent(pending.circleId)}/attachments`);
        xhr.setRequestHeader('X-Hearth-Request', '1');
        xhr.upload.onprogress = (e) => {
            if (pendingFile !== pending || !e.lengthComputable) return;
            setAttachProgress(e.loaded / e.total);
            setAttachStatus(`Preparing… ${Math.floor((e.loaded / e.total) * 100)}%`);
        };
        xhr.onload = () => {
            if (xhr.status === 200) resolve();
            else reject(new Error(xhr.responseText || `HTTP ${xhr.status}`));
        };
        xhr.onerror = () => reject(new Error('the connection to the local node failed'));
        xhr.send(form);
    });
}

async function sendPendingFile() {
    const pending = pendingFile;
    const sendBtn = document.getElementById('attach-send-btn');
    if (!pending || sendBtn.disabled) return;
    sendBtn.disabled = true;

    const authorName = document.getElementById('circle-author-input').value.trim() || 'Member';
    let name = document.getElementById('attach-name-input').value.trim() || pending.file.name;
    const caption = document.getElementById('attach-caption-input').value.trim();
    const sendOriginal = document.getElementById('attach-original-input').checked;
    let content = pending.file;
    try {
        if (pending.imageType && !sendOriginal) {
            setAttachStatus('Removing hidden details…');
            try {
                content = await reencodeImage(pending.file, pending.imageType);
            } catch (e) {
                throw new Error(`Could not remove hidden details: ${e.message}. Nothing was sent. Tick "Send original" to send the file as it is.`);
            }
            // Browsers that cannot write WebP return a PNG
            if (content.type !== pending.imageType) name = `${name.replace(/\.[^.]*$/, '')}.png`;
        }
        if (pendingFile !== pending) return; // cancelled

        localStorage.setItem('hearth_display_name', authorName);
        const form = new FormData();
        form.append('author_name', authorName);
        form.append('caption', caption);
        form.append('mime', content.type);
        form.append('file', content, name); // must be last
        await uploadFile(pending, form);
    } catch (e) {
        if (pendingFile !== pending) return;
        pending.xhr = null;
        setAttachProgress(null);
        setAttachStatus(e.message, true);
        sendBtn.disabled = false;
        return;
    }
    if (pendingFile === pending) {
        pending.xhr = null;
        closeAttachPanel();
    }
    await refreshActiveMessages();
}

// Runs every 2.5 s. Rows are matched by envelope_id and kept in place, never rebuilt, so
// playing media, text selections, and open controls survive a refresh.
function renderMessages(messages) {
    const feed = document.getElementById('message-feed');
    if (!feed) return;

    const distanceFromBottom = feed.scrollHeight - feed.scrollTop - feed.clientHeight;
    shouldAutoScroll = distanceFromBottom < 120;

    if (messages.length === 0) {
        if (!feed.querySelector('[data-empty-state]')) {
            feed.textContent = '';
            feed.appendChild(createEmptyFeedRow());
        }
        return;
    }

    const wantedIds = new Set(messages.map((msg) => msg.envelope_id));
    const rows = new Map();
    for (const el of Array.from(feed.children)) {
        const id = el.dataset.envelopeId;
        if (id && wantedIds.has(id)) {
            rows.set(id, el);
        } else {
            el.remove(); // a message no longer listed, or a placeholder
        }
    }

    // `next` is the row expected at this position. Rows already in order are not moved,
    // because re-inserting a media element would interrupt playback.
    let next = feed.firstElementChild;
    for (const msg of messages) {
        const row = rows.get(msg.envelope_id) || createMessageRow(msg.envelope_id);
        updateMessageRow(row, msg);
        if (row === next) {
            next = next.nextElementSibling;
        } else {
            feed.insertBefore(row, next);
        }
    }

    scrollToBottom();
}

async function bridgeMessage(sourceCircleId, sourceEnvelopeId, targetCircleId) {
    const authorInput = document.getElementById('circle-author-input');
    const bridgerName = (authorInput && authorInput.value.trim()) || 'Member';
    try {
        const res = await fetch(`/circles/${encodeURIComponent(sourceCircleId)}/bridge-share`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                source_envelope_id: sourceEnvelopeId,
                target_circle_id: targetCircleId,
                bridger_name: bridgerName,
                include_author: true,
            }),
        });
        if (!res.ok) {
            setFeedback(await res.text(), true);
            return;
        }
        setFeedback('Bridged consent-marked message into target Circle.');
    } catch (e) {
        setFeedback(`Bridge failed: ${e}`, true);
    }
}

async function refreshLanterns() {
    if (!activeCircleId) return;
    const list = document.getElementById('lantern-list');
    if (!list) return;
    try {
        const res = await fetch(`/circles/${encodeURIComponent(activeCircleId)}/lanterns`);
        if (!res.ok) return;
        const lanterns = await res.json();
        list.textContent = '';
        if (lanterns.length === 0) {
            const empty = document.createElement('div');
            empty.className = 'muted';
            empty.textContent = 'No Lantern relays attached yet. Run `cargo run -- --mode lantern` on an always-on host to add one.';
            list.appendChild(empty);
            return;
        }
        for (const l of lanterns) {
            const row = document.createElement('div');
            row.className = 'member-row';
            row.textContent = `🏮 ${l.onion_address}`;
            list.appendChild(row);
        }
    } catch (_) {
        // Ignore transient errors
    }
}

async function refreshCircles() {
    try {
        const res = await fetch('/circles');
        if (!res.ok) return;
        cachedCircles = await res.json();
        renderCircles();

        if (!activeCircleId && cachedCircles.length > 0) {
            selectCircle(cachedCircles[0].circle_id);
        } else if (activeCircleId) {
            const current = cachedCircles.find((c) => c.circle_id === activeCircleId);
            if (current) {
                updateActiveCircleHeader(current);
                renderMembersPanel(current);
            }
        }
    } catch (_) {
        // Ignore transient local polling errors
    }
}

function updateActiveCircleHeader(circle) {
    const nameEl = document.getElementById('active-circle-name');
    const metaEl = document.getElementById('active-circle-meta');
    const inviteBtn = document.getElementById('issue-invite-btn');
    const lanternsBtn = document.getElementById('toggle-lanterns-btn');
    const membersBtn = document.getElementById('toggle-members-btn');
    const msgInput = document.getElementById('circle-msg-input');
    const sendBtn = document.getElementById('circle-send-btn');

    if (!circle) return;
    document.getElementById('attach-btn').disabled = false;
    nameEl.textContent = circle.name;
    metaEl.textContent = `Epoch ${circle.current_epoch} · ${circle.trust_policy} · ${circle.ciphersuite}`;
    inviteBtn.disabled = false;
    if (lanternsBtn) lanternsBtn.disabled = false;
    membersBtn.disabled = false;
    msgInput.disabled = false;
    msgInput.placeholder = `Message #${circle.name} (hybrid PQ encrypted, batched sync)...`;
    sendBtn.disabled = false;
}

async function selectCircle(circleId) {
    if (circleId !== activeCircleId) {
        // Drop the previous Circle's rows now rather than when the new messages arrive
        const feed = document.getElementById('message-feed');
        if (feed) feed.textContent = '';
        attachments = new Map();
        attachmentStorage = null;
        // Never let a file chosen for one Circle be sent to another. A running upload keeps its Circle.
        if (pendingFile && !pendingFile.xhr) closeAttachPanel();
    }
    activeCircleId = circleId;
    renderCircles();
    const circle = cachedCircles.find((c) => c.circle_id === circleId);
    updateActiveCircleHeader(circle);
    renderMembersPanel(circle);
    await refreshLanterns();
    await refreshActiveMessages();
}

async function refreshActiveMessages() {
    if (!activeCircleId) return;
    const circleId = activeCircleId;
    const seq = ++messageRequestSeq;
    try {
        const base = `/circles/${encodeURIComponent(circleId)}`;
        const [res, filesRes] = await Promise.all([fetch(`${base}/messages`), fetch(`${base}/attachments`)]);
        if (!res.ok) return;
        const msgs = await res.json();
        const files = filesRes.ok ? await filesRes.json() : null;
        // Ignore a response for a Circle the user has left, or one overtaken by a newer response
        if (circleId !== activeCircleId || seq < renderedMessageSeq) return;
        renderedMessageSeq = seq;
        // On an error keep the last list, so that players stay
        if (files) {
            attachments = new Map(files.attachments.map((a) => [a.manifest_envelope_id, a]));
            attachmentStorage = files.storage;
        }
        renderMessages(msgs);
    } catch (_) {
        // Ignore transient errors
    }
}

async function evictMember(circleId, peerId) {
    try {
        const res = await fetch(`/circles/${encodeURIComponent(circleId)}/remove`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ peer_id: peerId }),
        });
        if (!res.ok) {
            setFeedback(await res.text(), true);
            return;
        }
        setFeedback('Member evicted; MLS epoch rotated & Tor client auth revoked.');
        await refreshCircles();
    } catch (e) {
        setFeedback(`Eviction failed: ${e}`, true);
    }
}

document.addEventListener('DOMContentLoaded', () => {
    const createForm = document.getElementById('create-circle-form');
    const joinForm = document.getElementById('join-circle-form');
    const verifyIntroForm = document.getElementById('verify-intro-form');
    const chatForm = document.getElementById('circle-chat-form');
    const issueInviteBtn = document.getElementById('issue-invite-btn');
    const toggleLanternsBtn = document.getElementById('toggle-lanterns-btn');
    const toggleMembersBtn = document.getElementById('toggle-members-btn');
    const copyInviteBtn = document.getElementById('copy-invite-btn');
    const closeInviteBtn = document.getElementById('close-invite-btn');
    const closeSafetyBtn = document.getElementById('close-safety-btn');
    const toggleVerifiedBtn = document.getElementById('toggle-verified-btn');
    const inviteBox = document.getElementById('invite-box');
    const safetyBox = document.getElementById('safety-box');
    const inviteOutput = document.getElementById('invite-uri-output');
    const lanternsPanel = document.getElementById('lanterns-panel');
    const attachLanternForm = document.getElementById('attach-lantern-form');
    const membersPanel = document.getElementById('members-panel');
    const authorInput = document.getElementById('circle-author-input');

    const savedName = localStorage.getItem('hearth_display_name');
    if (savedName && authorInput) {
        authorInput.value = savedName;
    }

    // Night (Dark) / Day (Light) Wilderness Flyover + Theme toggle
    const themeBtn = document.getElementById('theme-mode-btn');
    let currentTheme = localStorage.getItem('hearth_theme_mode') || 'night';
    const applyThemeMode = () => {
        document.body.setAttribute('data-theme', currentTheme);
        localStorage.setItem('hearth_theme_mode', currentTheme);
        if (themeBtn) {
            themeBtn.textContent = currentTheme === 'day' ? 'MODE: DAY' : 'MODE: NIGHT';
        }
        window.dispatchEvent(new CustomEvent('hearth-theme-change', { detail: { theme: currentTheme } }));
    };
    applyThemeMode();
    if (themeBtn) {
        themeBtn.addEventListener('click', () => {
            currentTheme = currentTheme === 'night' ? 'day' : 'night';
            applyThemeMode();
        });
    }

    // Greenhouse Signal Glitchcore intensity toggle (defaults to MAX corrupted)
    const glitchModes = [
        { key: 'corrupted', label: 'GLITCH: MAX' },
        { key: 'balanced', label: 'GLITCH: MID' },
        { key: 'calm', label: 'GLITCH: CALM' },
    ];
    const glitchBtn = document.getElementById('glitch-mode-btn');
    const savedGlitch = localStorage.getItem('hearth_glitch_mode') || 'corrupted';
    let glitchIdx = Math.max(0, glitchModes.findIndex((m) => m.key === savedGlitch));
    const applyGlitchMode = () => {
        const mode = glitchModes[glitchIdx];
        document.body.setAttribute('data-glitch', mode.key);
        localStorage.setItem('hearth_glitch_mode', mode.key);
        if (glitchBtn) glitchBtn.textContent = mode.label;
    };
    applyGlitchMode();
    if (glitchBtn) {
        glitchBtn.addEventListener('click', () => {
            glitchIdx = (glitchIdx + 1) % glitchModes.length;
            applyGlitchMode();
        });
    }

    if (createForm) {
        createForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const name = document.getElementById('circle-name-input').value.trim();
            const displayName = document.getElementById('creator-name-input').value.trim();
            if (!name || !displayName) return;

            localStorage.setItem('hearth_display_name', displayName);
            if (authorInput) authorInput.value = displayName;

            const res = await fetch('/circles', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ name, display_name: displayName }),
            });
            if (!res.ok) {
                setFeedback(await res.text(), true);
                return;
            }
            const created = await res.json();
            createForm.reset();
            setFeedback(`Created Circle "${created.name}".`);
            await refreshCircles();
            await selectCircle(created.circle_id);
        });
    }

    if (joinForm) {
        joinForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const inviteUri = document.getElementById('invite-uri-input').value.trim();
            const displayName = document.getElementById('join-name-input').value.trim();
            if (!inviteUri || !displayName) return;

            localStorage.setItem('hearth_display_name', displayName);
            if (authorInput) authorInput.value = displayName;
            setFeedback('Connecting over Tor to redeem MemberVouch invite...');

            const res = await fetch('/circles/join', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ invite_uri: inviteUri, display_name: displayName }),
            });
            if (!res.ok) {
                setFeedback(await res.text(), true);
                return;
            }
            const joined = await res.json();
            joinForm.reset();
            setFeedback(`Joined Circle "${joined.name}" at Epoch ${joined.current_epoch}.`);
            await refreshCircles();
            await selectCircle(joined.circle_id);
        });
    }

    if (verifyIntroForm) {
        verifyIntroForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const input = document.getElementById('verify-intro-uri');
            const out = document.getElementById('verify-intro-result');
            const uri = input.value.trim();
            if (!uri) return;
            const res = await fetch('/bridges/verify-introduction', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ intro_uri: uri }),
            });
            if (!res.ok) {
                out.textContent = await res.text();
                out.className = 'feedback feedback-error';
                return;
            }
            const intro = await res.json();
            out.textContent = `✓ VALID VOUCH: ${intro.introduced_display_name} (${shortId(intro.introduced_peer_id)}) from "${intro.source_circle_label}" — vouched by ${shortId(intro.vouched_by_peer_id)}`;
            out.className = 'feedback feedback-ok';
        });
    }

    if (issueInviteBtn) {
        issueInviteBtn.addEventListener('click', async () => {
            if (!activeCircleId) return;
            const res = await fetch(`/circles/${encodeURIComponent(activeCircleId)}/invite`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ ttl_secs: 86400 }),
            });
            if (!res.ok) {
                setFeedback(await res.text(), true);
                return;
            }
            const data = await res.json();
            showQrBox(
                'SINGLE-USE MEMBERVOUCH INVITE (INCLUDES TOR CLIENT AUTH):',
                data.invite_uri,
                data.qr_svg_data_uri
            );
            setFeedback('Issued single-use MemberVouch invite + QR code (valid 24h).');
        });
    }

    if (copyInviteBtn) {
        copyInviteBtn.addEventListener('click', async () => {
            if (inviteOutput && inviteOutput.value) {
                await navigator.clipboard.writeText(inviteOutput.value);
                setFeedback('URI copied to clipboard.');
            }
        });
    }

    if (closeInviteBtn) {
        closeInviteBtn.addEventListener('click', () => inviteBox.classList.add('hidden'));
    }

    if (closeSafetyBtn && safetyBox) {
        closeSafetyBtn.addEventListener('click', () => safetyBox.classList.add('hidden'));
    }

    if (toggleVerifiedBtn) {
        toggleVerifiedBtn.addEventListener('click', async () => {
            if (!activeSafetyTarget) return;
            const nextState = !activeSafetyTarget.verified;
            const res = await fetch(
                `/circles/${encodeURIComponent(activeSafetyTarget.circleId)}/members/${encodeURIComponent(activeSafetyTarget.peerId)}/verify`,
                {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ verified: nextState }),
                }
            );
            if (!res.ok) {
                setFeedback(await res.text(), true);
                return;
            }
            activeSafetyTarget.verified = nextState;
            toggleVerifiedBtn.textContent = nextState ? 'Unmark Verified' : 'Mark Verified';
            setFeedback(nextState ? 'Member marked cryptographically verified.' : 'Verification cleared.');
            await refreshCircles();
        });
    }

    if (toggleLanternsBtn && lanternsPanel) {
        toggleLanternsBtn.addEventListener('click', () => {
            lanternsPanel.classList.toggle('hidden');
            refreshLanterns();
        });
    }

    if (attachLanternForm) {
        attachLanternForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            if (!activeCircleId) return;
            const onionInput = document.getElementById('lantern-onion-input');
            const onionAddress = onionInput.value.trim();
            if (!onionAddress) return;
            const res = await fetch(`/circles/${encodeURIComponent(activeCircleId)}/lanterns`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ onion_address: onionAddress }),
            });
            if (!res.ok) {
                setFeedback(await res.text(), true);
                return;
            }
            onionInput.value = '';
            setFeedback('Attached zero-knowledge Lantern relay to Circle.');
            await refreshLanterns();
        });
    }

    if (toggleMembersBtn) {
        toggleMembersBtn.addEventListener('click', () => membersPanel.classList.toggle('hidden'));
    }

    const attachInput = document.getElementById('attach-file-input');
    document.getElementById('attach-btn').addEventListener('click', () => {
        if (!pendingFile || !pendingFile.xhr) attachInput.click();
    });
    attachInput.addEventListener('change', () => {
        if (attachInput.files.length > 0) openAttachPanel(attachInput.files[0]);
    });
    document.getElementById('attach-cancel-btn').addEventListener('click', closeAttachPanel);
    document.getElementById('attach-panel').addEventListener('submit', (e) => {
        e.preventDefault();
        sendPendingFile();
    });

    // Media that finishes loading makes the feed taller, so remember whether it was at the bottom
    const feed = document.getElementById('message-feed');
    feed.addEventListener('scroll', () => {
        shouldAutoScroll = feed.scrollHeight - feed.scrollTop - feed.clientHeight < 120;
    });

    if (chatForm) {
        chatForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            if (!activeCircleId) return;
            const msgInput = document.getElementById('circle-msg-input');
            const shareableInput = document.getElementById('circle-shareable-input');
            const content = msgInput.value.trim();
            const authorName = (authorInput && authorInput.value.trim()) || 'Member';
            const shareable = Boolean(shareableInput && shareableInput.checked);
            if (!content) return;

            localStorage.setItem('hearth_display_name', authorName);
            const res = await fetch(`/circles/${encodeURIComponent(activeCircleId)}/messages`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ author_name: authorName, content, shareable }),
            });
            if (!res.ok) {
                setFeedback(await res.text(), true);
                return;
            }
            msgInput.value = '';
            if (shareableInput) shareableInput.checked = false;
            await refreshActiveMessages();
        });
    }

    refreshCircles();
    setInterval(refreshCircles, 5000);
    setInterval(refreshActiveMessages, 2500);
});
