export default function FindingSource({ source, filePath, line }) {
  if (source?.kind === 'web_campaign') {
    const origin = [source.modelProvider, source.model, source.harness].filter(Boolean).join(' · ');
    return (
      <dl className="finding-source">
        <dt>Web target</dt>
        <dd>
          {source.targetUrl ? (
            <a href={source.targetUrl} target="_blank" rel="noreferrer" className="mono">
              {source.targetUrl}
            </a>
          ) : (
            'Unavailable'
          )}
        </dd>
        <dt>Campaign task</dt>
        <dd>
          {source.taskId ? `#${source.taskId}` : 'Unavailable'}
          {source.vulnerabilityClass ? ` · ${source.vulnerabilityClass}` : ''}
          {Number.isInteger(source.routeCount)
            ? ` · ${source.routeCount} route${source.routeCount === 1 ? '' : 's'}`
            : ''}
        </dd>
        <dt>Finding schema</dt>
        <dd>{Number.isInteger(source.schemaVersion) ? `v${source.schemaVersion}` : 'legacy / unspecified'}</dd>
        <dt>Test identity</dt>
        <dd>{source.authProfile || 'Unauthenticated'}</dd>
        <dt>Validation</dt>
        <dd>{String(source.validation || 'unverified').replaceAll('_', ' ')}</dd>
        <dt>Evidence artifact</dt>
        <dd>
          {source.evidenceArtifact?.availability || 'not recorded'}
          {source.evidenceArtifact?.sha256 ? ` · SHA-256 ${source.evidenceArtifact.sha256}` : ''}
        </dd>
        {origin && (
          <>
            <dt>Execution</dt>
            <dd>{origin}</dd>
          </>
        )}
      </dl>
    );
  }
  const file = filePath ? (
    <span className="mono">
      {filePath}
      {line > 0 ? `:${line}` : ''}
    </span>
  ) : null;
  const origin = [source?.modelProvider, source?.model, source?.harness].filter(Boolean).join(' · ');

  return (
    <dl className="finding-source">
      {source?.repository && (
        <>
          <dt>Repository</dt>
          <dd>{source.repository}</dd>
        </>
      )}
      {file && (
        <>
          <dt>Reported location</dt>
          <dd>
            {source?.locationUrl ? (
              <a href={source.locationUrl} target="_blank" rel="noreferrer">
                {file}
              </a>
            ) : (
              file
            )}
          </dd>
        </>
      )}
      <dt>Checked-out revision</dt>
      <dd>
        {source?.revisionUrl ? (
          <a href={source.revisionUrl} target="_blank" rel="noreferrer" className="mono" title={source.revision}>
            {source.revision.slice(0, 12)}
          </a>
        ) : source?.revision ? (
          <span className="mono">{source.revision}</span>
        ) : source?.localSnapshot ? (
          'Local snapshot'
        ) : (
          'Unavailable'
        )}
      </dd>
      {source?.stepId && (
        <>
          <dt>Producing step</dt>
          <dd>
            #{source.stepId}
            {origin && ` · ${origin}`}
          </dd>
        </>
      )}
    </dl>
  );
}
