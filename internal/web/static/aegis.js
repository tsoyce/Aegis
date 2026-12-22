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
// v0.6: Ctrl+K (⌘K) и «/» — к поиску в шапке.
document.addEventListener('keydown', (e) => {
  const f = document.getElementById('find');
  if (!f) return;
  const typing = /INPUT|TEXTAREA|SELECT/.test(document.activeElement?.tagName || '');
  if (((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') || (e.key === '/' && !typing)) {
    e.preventDefault();
    f.focus();
    f.select();
  }
});
// v0.8.4: открытая вкладка и выбранный вид не прячутся за краем узкого экрана.
document.querySelectorAll('.tabs [aria-current], .kinds [aria-current]').forEach((a) => {
  const box = a.parentElement;
  if (box.scrollWidth <= box.clientWidth) return;
  box.scrollLeft = a.offsetLeft - (box.clientWidth - a.offsetWidth) / 2;
});
