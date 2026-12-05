import {pageText} from './response_url_helpers.js';

export async function currentPage(el) {
  const address = new URL(window.location.href);
  address.searchParams.set('page', '2');
  const response = await fetch(address.toString());
  const value = await response.text();
  el.innerHTML = value;
}

export function pageOrigin(el) {
  const value = window.location.origin;
  el.innerHTML = value;
}

export async function ownHelper(el) {
  const value = await pageText('/internal');
  el.innerHTML = value;
}

export async function externalHelper(el) {
  const value = await pageText('https://content.example.invalid/news');
  el.innerHTML = value;
}

export async function externalOrLocal(el) {
  const address = new URL(el.getAttribute('data-src'), window.location.origin);
  const response = await fetch(address.href);
  const value = await response.text();
  el.innerHTML = value;
}

async function localText(address) {
  const response = await fetch(address);
  return await response.text();
}

export async function localWrapper(el) {
  const value = await localText('/internal');
  el.innerHTML = value;
}

export async function independentSource(req, el) {
  const value = await pageText('/internal');
  el.innerHTML = req.query.title + value;
}
