// Zero-argument helpers whose return value is read from the page URL.
export function getCampaign() {
  const params = new URLSearchParams(window.location.search);
  return params.get('campaign');
}

export const getRef = () => {
  const params = new URLSearchParams(window.location.search);
  return document.referrer || params.get('ref');
};
