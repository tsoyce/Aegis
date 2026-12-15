// Живая лента: новые события сверху, не больше 300 строк на экране.
(() => {
  const feed = document.getElementById('feed');
  if (!feed || !feed.dataset.stream || !window.EventSource) return;
  const es = new EventSource(feed.dataset.stream);
  es.onmessage = (e) => {
    const t = document.createElement('template');
    t.innerHTML = e.data;
    const row = t.content.firstElementChild;
    if (!row) return;
    const empty = feed.querySelector('p.mute');
    if (empty) empty.remove();
    feed.prepend(row);
    while (feed.children.length > 300) feed.lastElementChild.remove();
  };
})();
