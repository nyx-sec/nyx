// Zero-argument helpers whose return value is read from the page URL.
export function getCampaign() {
  const params = new URLSearchParams(window.location.search);
  return params.get('campaign');
}

export const getRef = () => {
  const params = new URLSearchParams(window.location.search);
  return document.referrer || params.get('ref');
};

export function getTitle() {
  const params = new URLSearchParams(window.location.search);
  return params.has('title') ? params.get('title') : 'Untitled';
}

export function getQuery() {
  try {
    const params = new URLSearchParams(window.location.search);
    return params.get('q');
  } catch (error) {
    console.warn('bad query', error);
  }
}

export function getDeployKey() {
  return process.env.DEPLOY_KEY;
}
