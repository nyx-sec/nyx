import {configuredTitle} from './response_helpers.js';

export async function configuredEndpoint(el) {
  const endpoint = process.env.PAGE_URL;
  const response = await fetch(endpoint);
  const text = await response.text();
  el.innerHTML = text;
}

export async function mixedMarkup(el) {
  const prefix = process.env.PAGE_PREFIX;
  const response = await fetch('https://content.example.invalid/list');
  const text = await response.text();
  el.innerHTML = prefix + text;
}

export async function requestPayload(req, el) {
  const data = req.query.title;
  const response = await fetch('https://content.example.invalid/list', {method: 'POST', body: data});
  const text = await response.text();
  el.innerHTML = text;
}

export async function requestEndpoint(req, el) {
  const endpoint = req.query.url;
  const response = await fetch(endpoint);
  const text = await response.text();
  el.innerHTML = text;
}

export async function importedConfig(el) {
  const prefix = configuredTitle();
  const response = await fetch('https://content.example.invalid/list');
  const text = await response.text();
  el.innerHTML = prefix + text;
}
