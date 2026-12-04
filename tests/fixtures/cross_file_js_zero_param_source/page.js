import { getCampaign, getQuery, getRef, getTitle } from './query';

export function showCampaign(el) {
  const campaign = getCampaign();
  el.innerHTML = '<p>' + campaign + '</p>';
}

export function showRef(el) {
  el.innerHTML = getRef();
}

export function showTitle(el) {
  el.innerHTML = getTitle();
}

export function showQuery(el) {
  el.innerHTML = getQuery();
}
