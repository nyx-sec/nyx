import ky from 'ky';

type Article = { title: string; bodyHtml: string };

export async function ArticlePage({ slug }: { slug: string }) {
  const article = await ky.get(`https://cms.example.com/articles/${encodeURIComponent(slug)}`).json<Article>();
  return <article dangerouslySetInnerHTML={{ __html: article.bodyHtml }} />;
}

export async function Teaser() {
  const res = await fetch('https://cms.example.com/teaser');
  const teaser: Article = await res.json();
  return <section dangerouslySetInnerHTML={{ __html: teaser.bodyHtml }} />;
}

export async function TeaserTitle() {
  const res = await fetch('https://cms.example.com/teaser');
  const teaser: Article = await res.json();
  return <h1>{teaser.title}</h1>;
}

export async function OwnTeaser() {
  const teaser = await ky.get('api/teaser').json<Article>();
  return <section dangerouslySetInnerHTML={{ __html: teaser.bodyHtml }} />;
}
