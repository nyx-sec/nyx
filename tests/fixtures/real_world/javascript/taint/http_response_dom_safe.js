import axios from 'axios';
import DOMPurify from 'dompurify';

function showNoticeText() {
  axios.get('https://status.example.com/notice').then((res) => {
    document.getElementById('notice').textContent = res.data.html;
  });
}

async function showCommentClean(id) {
  const res = await fetch('https://comments.example.com/c/' + encodeURIComponent(id));
  const comment = await res.json();
  document.getElementById('comment').innerHTML = DOMPurify.sanitize(comment.body);
}

async function showOwnPage(slug) {
  const res = await fetch(`/api/pages/${encodeURIComponent(slug)}`);
  const page = await res.json();
  document.getElementById('page').innerHTML = page.html;
}

function showOwnBanner() {
  axios.get('/api/banner').then((res) => {
    document.getElementById('banner').innerHTML = res.data;
  });
}

async function followRedirect() {
  const res = await fetch('https://auth.example.com/session');
  const { next } = await res.json();
  window.location.href = next;
}

function showFromStore(store) {
  store.fetch('https://cms.example.com/notice').then((html) => {
    document.getElementById('store').innerHTML = html;
  });
}

showNoticeText();
showCommentClean('1');
showOwnPage('about');
showOwnBanner();
followRedirect();
showFromStore({ fetch: () => Promise.resolve('') });
