import { getCampaign, getDeployKey } from './query';

function postJson(url, body) {
  return fetch(url, { method: 'POST', body: JSON.stringify(body) });
}

// The campaign comes from the visitor's own URL, so sending it is no leak.
export function trackCampaign() {
  return postJson('/api/track', { campaign: getCampaign() });
}

// The deploy key is the operator's secret.
export function reportKey() {
  return postJson('/api/report', { key: getDeployKey() });
}
