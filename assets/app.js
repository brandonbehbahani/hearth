let shouldAutoScroll = true;

function scrollToBottom() {
    const feed = document.getElementById('message-feed');
    if (feed && shouldAutoScroll) {
        feed.scrollTop = feed.scrollHeight;
    }
}

document.addEventListener('htmx:beforeSwap', function (evt) {
    if (evt.detail.target && evt.detail.target.id === 'message-feed') {
        const feed = document.getElementById('message-feed');
        if (feed) {
            const distanceFromBottom = feed.scrollHeight - feed.scrollTop - feed.clientHeight;
            shouldAutoScroll = distanceFromBottom < 100;
        }
    }
});

document.addEventListener('htmx:afterSettle', function (evt) {
    if (evt.detail.target && evt.detail.target.id === 'message-feed') {
        scrollToBottom();
        if (shouldAutoScroll) {
            setTimeout(scrollToBottom, 50);
            setTimeout(scrollToBottom, 200);
        }
    }
});

document.addEventListener('htmx:afterRequest', function (evt) {
    const elt = evt.detail.elt;
    if (elt && (elt.id === 'connect-form' || elt.id === 'chat-form')) {
        elt.reset();
    }
});

document.addEventListener('DOMContentLoaded', () => {
    const lightbox = document.getElementById('lightbox');
    const lightboxImg = document.getElementById('lightbox-img');
    if (!lightbox || !lightboxImg) return;

    document.body.addEventListener('click', (e) => {
        if (e.target.tagName === 'IMG' && e.target.closest('.message')) {
            lightboxImg.src = e.target.src;
            lightbox.style.display = 'flex';
        }
    });

    lightbox.addEventListener('click', () => {
        lightbox.style.display = 'none';
        lightboxImg.src = '';
    });
});
