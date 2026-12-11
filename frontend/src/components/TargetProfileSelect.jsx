const TARGET_PROFILES = [
  ['all', 'Any target'],
  ['repository', 'General repository'],
  ['web2', 'Web2 application'],
  ['web3', 'Web3 / smart contracts'],
];

export function TargetProfileField({ value = 'all', onChange, style }) {
  return (
    <label style={{ display: 'grid', gap: 5, fontSize: 11, color: 'var(--text-3)', ...style }}>
      TARGET PROFILE
      <select
        value={value || 'all'}
        onChange={(event) => onChange(event.target.value)}
        style={{
          height: 34,
          borderRadius: 7,
          border: '1px solid var(--border)',
          background: 'var(--surface)',
          color: 'var(--text)',
          padding: '0 9px',
        }}
      >
        {TARGET_PROFILES.map(([profile, label]) => (
          <option key={profile} value={profile}>
            {label}
          </option>
        ))}
      </select>
    </label>
  );
}

export function ResourceProvenance({ resource }) {
  if (!resource) return null;
  const label = resource.targetProfile || 'all';
  return (
    <div className="mono" style={{ display: 'flex', gap: 6, flexWrap: 'wrap', fontSize: 10.5, color: 'var(--text-3)' }}>
      <span>{label}</span>
      <span>v{resource.resourceVersion || 1}</span>
      <span>{resource.stale ? 'stale' : resource.sourceRevision ? 'source tracked' : 'legacy source unpinned'}</span>
    </div>
  );
}
