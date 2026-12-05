import axios from 'axios';

const registry = axios.create({ baseURL: 'https://registry.example.com' });

function showNotice() {
  axios.get('https://status.example.com/notice').then((res) => {
    document.getElementById('notice').innerHTML = res.data.html;
  });
}

async function showComment(id) {
  const res = await fetch('https://comments.example.com/c/' + encodeURIComponent(id));
  const comment = await res.json();
  document.getElementById('comment').insertAdjacentHTML('beforeend', comment.body);
}

async function showReadme(name) {
  const { data } = await registry.get(`https://registry.example.com/pkg/${name}`);
  document.getElementById('readme').innerHTML = data.readmeHtml;
}

function showBanner(feedUrl) {
  fetch(feedUrl)
    .then((r) => r.text())
    .then((html) => {
      document.write(html);
    });
}

showNotice();
showComment('1');
showReadme('left-pad');
showBanner(document.body.dataset.feed);
