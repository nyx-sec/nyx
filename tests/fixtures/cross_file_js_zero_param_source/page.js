import { getCampaign, getRef } from './query';

export function showCampaign(el) {
  const campaign = getCampaign();
  el.innerHTML = '<p>' + campaign + '</p>';
}

export function showRef(el) {
  el.innerHTML = getRef();
}
