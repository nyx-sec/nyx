export async function pageText(address) {
  const response = await fetch(address);
  return await response.text();
}

export async function origin(el) {
  const response = await fetch('https://content.example.invalid/news');
  const markup = await response.text();
  el.innerHTML = markup;
}
