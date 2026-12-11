export const REVIEW_STATUSES = [
  { value: 'unreviewed', label: 'Unreviewed' },
  { value: 'needs_evidence', label: 'Needs evidence' },
  { value: 'confirmed', label: 'Confirmed' },
  { value: 'false_positive', label: 'False positive' },
  { value: 'accepted_risk', label: 'Accepted risk' },
  { value: 'fixed', label: 'Fixed' },
];

export function reviewStatusLabel(status) {
  return REVIEW_STATUSES.find(({ value }) => value === status)?.label ?? REVIEW_STATUSES[0].label;
}
