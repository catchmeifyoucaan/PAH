const OBJECT_PARAMETER = /(?:^id$|(?:_|-)?(?:id|uuid|objectkey|resourcekey)$)/i;
const SHARED_INFRA_TECH = new Set([
  'amazon cloudfront',
  'cloudflare',
  'cloudflare bot management',
  'hsts',
  'http/3',
  'nginx',
]);

function asList(value) {
  return Array.isArray(value) ? value : [];
}

function normalizeSources(value) {
  const raw = Array.isArray(value) ? value : String(value || 'recon').split(',');
  return [...new Set(raw.map((item) => String(item || '').trim()).filter(Boolean))];
}

function endpointKey(method, rawUrl) {
  try {
    const url = new URL(String(rawUrl));
    const names = [];
    url.searchParams.forEach((_value, name) => names.push(name));
    url.search = '';
    for (const name of names) url.searchParams.append(name, '');
    url.hash = '';
    return `${String(method || 'GET').toUpperCase()} ${url.toString()}`;
  } catch {
    return `${String(method || 'GET').toUpperCase()} ${String(rawUrl || '').split('#', 1)[0]}`;
  }
}

function hostname(rawUrl) {
  try {
    return new URL(String(rawUrl || '')).hostname.toLowerCase();
  } catch {
    return '';
  }
}

function redactUrl(rawUrl) {
  try {
    const url = new URL(String(rawUrl || ''));
    url.username = '';
    url.password = '';
    for (const name of new Set(url.searchParams.keys())) url.searchParams.set(name, '');
    url.hash = '';
    return url.toString();
  } catch {
    return String(rawUrl || '').split(/[?#]/, 1)[0];
  }
}

function addNode(nodes, node) {
  if (!node?.id) return;
  const current = nodes.get(node.id);
  nodes.set(node.id, current ? { ...current, ...node } : node);
}

function addEdge(edges, edge) {
  if (!edge.from || !edge.to) return;
  const key = `${edge.from}\u0000${edge.to}\u0000${edge.relation}`;
  if (!edges.has(key)) edges.set(key, edge);
}

function sourceConfidence(sources) {
  if (sources.includes('browser') || sources.includes('browser_network')) return 0.98;
  if (sources.includes('http_probe') || sources.includes('crawl') || sources.includes('form')) return 0.94;
  if (sources.includes('openapi') || sources.includes('api_spec')) return 0.9;
  if (sources.includes('javascript')) return 0.82;
  if (sources.includes('historical_archive')) return 0.65;
  return 0.75;
}

export function buildWebInvestigationGraph(surface = {}, taskResponse = {}) {
  const nodes = new Map();
  const edges = new Map();
  const targets = asList(surface.targets);
  const endpoints = asList(surface.endpoints);
  const targetProfile = surface.targetProfile || taskResponse.campaign?.targetProfile || {};
  const tasks = asList(taskResponse.tasks);
  const controlledObjects = asList(surface.targetSpec?.controlled_test_objects);
  const hostsById = new Map(targets.map((target) => [String(target.id), target]));
  const hostNodeByValue = new Map();
  const endpointNodeById = new Map();
  const endpointNodeByRoute = new Map();

  for (const target of targets) {
    const id = `host:${target.id}`;
    const host = String(target.value || '').toLowerCase();
    hostNodeByValue.set(host, id);
    addNode(nodes, {
      id,
      kind: 'host',
      label: target.value,
      value: target.value,
      scope: target.state || 'unknown',
      sources: normalizeSources(target.source),
      observations: asList(target.observations),
      verified: asList(target.observations).some((item) => item.response_status != null),
    });
  }

  const techGroups = new Map();
  for (const target of targets) {
    const rawTech = Array.isArray(target.tech) ? target.tech : [];
    const technologies = [
      ...new Set(
        rawTech
          .map((item) => (typeof item === 'string' ? item : item?.name))
          .map((name) => String(name || '').trim())
          .filter((name) => name && !SHARED_INFRA_TECH.has(name.toLowerCase()))
      ),
    ].sort((a, b) => a.localeCompare(b));
    if (!technologies.length) continue;
    const signature = technologies.map((name) => name.toLowerCase()).join('|');
    if (!techGroups.has(signature)) techGroups.set(signature, { technologies, targets: [] });
    techGroups.get(signature).targets.push(target);
  }
  for (const [signature, group] of techGroups) {
    const productId = `product-hypothesis:${encodeURIComponent(signature)}`;
    if (group.targets.length > 1) {
      addNode(nodes, {
        id: productId,
        kind: 'product_hypothesis',
        label: `Potential product · ${group.technologies.join(', ')}`,
        technologies: group.technologies,
        state: 'inferred',
        confidence: group.technologies.length > 1 ? 0.72 : 0.52,
      });
      for (const target of group.targets) {
        addEdge(edges, {
          from: hostNodeByValue.get(String(target.value || '').toLowerCase()),
          to: productId,
          relation: 'may_serve_same_product',
          state: 'inferred',
          confidence: group.technologies.length > 1 ? 0.72 : 0.52,
          basis: 'matching per-host technology fingerprints; product relationship is not confirmed',
        });
      }
    }
    for (const technology of group.technologies) {
      const technologyId = `technology:${encodeURIComponent(technology.toLowerCase())}`;
      addNode(nodes, { id: technologyId, kind: 'technology', label: technology, state: 'observed' });
      if (group.targets.length > 1) {
        addEdge(edges, {
          from: productId,
          to: technologyId,
          relation: 'fingerprinted_with',
          state: 'observed',
          confidence: 0.9,
          basis: 'per-host HTTP fingerprint',
        });
      } else {
        const target = group.targets[0];
        addEdge(edges, {
          from: hostNodeByValue.get(String(target.value || '').toLowerCase()),
          to: technologyId,
          relation: 'uses_technology',
          state: 'observed',
          confidence: 0.82,
          basis: 'per-host HTTP fingerprint',
        });
      }
    }
  }

  for (const endpoint of endpoints) {
    const routeKey = endpointKey(endpoint.method, endpoint.url);
    const id = endpoint.id != null ? `endpoint:${endpoint.id}` : `endpoint:${encodeURIComponent(routeKey)}`;
    const target = hostsById.get(String(endpoint.targetId));
    const sources = normalizeSources(endpoint.source);
    const params = [...new Set([...asList(endpoint.params), ...asList(endpoint.bodyParams)].map(String))];
    addNode(nodes, {
      id,
      kind: 'endpoint',
      label: `${String(endpoint.method || 'GET').toUpperCase()} ${endpoint.path || endpoint.url}`,
      url: endpoint.url,
      method: String(endpoint.method || 'GET').toUpperCase(),
      path: endpoint.path || null,
      params,
      bodyParams: asList(endpoint.bodyParams),
      responseStatus: endpoint.responseStatus ?? null,
      contentType: endpoint.contentType || null,
      sources,
      observations: asList(endpoint.observations),
      state: endpoint.responseStatus == null ? 'candidate' : 'observed',
      scope: target?.state || 'unknown',
    });
    if (endpoint.id != null) endpointNodeById.set(String(endpoint.id), id);
    endpointNodeByRoute.set(routeKey, id);
    if (target) {
      addEdge(edges, {
        from: hostNodeByValue.get(String(target.value || '').toLowerCase()),
        to: id,
        relation: 'has_endpoint',
        state: 'observed',
        confidence: sourceConfidence(sources),
        basis: sources.join(', ') || 'recon',
      });
    }

    if (sources.includes('openapi') || sources.includes('api_spec')) {
      const host = String(target?.value || hostname(endpoint.url));
      if (host) {
        const normalizedHost = host.toLowerCase();
        const specId = `api_spec:${encodeURIComponent(normalizedHost)}`;
        addNode(nodes, {
          id: specId,
          kind: 'api_spec',
          label: `API specification · ${normalizedHost}`,
          state: 'observed',
        });
        addEdge(edges, {
          from: specId,
          to: id,
          relation: 'declares_endpoint',
          state: 'observed',
          confidence: 0.9,
          basis: sources.join(', '),
        });
      }
    }

    for (const parameter of params) {
      if (!OBJECT_PARAMETER.test(parameter)) continue;
      const objectId = `object_type:${encodeURIComponent(parameter.toLowerCase())}`;
      addNode(nodes, {
        id: objectId,
        kind: 'object_type_hypothesis',
        label: `Possible object identifier · ${parameter}`,
        parameter,
        state: 'inferred',
      });
      addEdge(edges, {
        from: id,
        to: objectId,
        relation: 'may_reference_object',
        state: 'inferred',
        confidence: 0.65,
        basis: `observed parameter name: ${parameter}`,
      });
    }
  }

  const clientAssets = asList(targetProfile.javascript_assets);
  const clientAssetIds = new Map(
    clientAssets
      .filter((asset) => asset.url)
      .map((asset) => [String(asset.url), `client_asset:${asset.sha256 || encodeURIComponent(asset.url || '')}`])
  );
  for (const asset of clientAssets) {
    const id = `client_asset:${asset.sha256 || encodeURIComponent(asset.url || '')}`;
    const assetKind = String(asset.asset_kind || (asset.is_source_map ? 'source_map' : 'javascript'));
    const host = String(
      assetKind === 'external_dependency' ? asset.reference_host || '' : asset.host || ''
    ).toLowerCase();
    addNode(nodes, {
      id,
      kind:
        assetKind === 'web_manifest'
          ? 'web_manifest'
          : assetKind === 'external_dependency'
            ? 'external_dependency'
            : assetKind === 'worker'
              ? 'worker_script'
              : asset.is_source_map
                ? 'source_map'
                : 'client_asset',
      label: asset.url || 'Client asset',
      url: asset.url || null,
      sha256: asset.sha256 || null,
      state: asset.state || 'observed',
      assetKind,
      analysisVersion: asset.analysis_version || targetProfile.javascript_analysis_version || null,
      observedAt: asset.observed_at || null,
      contentType: asset.content_type || null,
      sourceMapState: asset.source_map_state || null,
      clientSources: asList(asset.client_sources),
      clientSinks: asList(asset.client_sinks),
    });
    const hostNode = hostNodeByValue.get(host);
    if (hostNode) {
      addEdge(edges, {
        from: hostNode,
        to: id,
        relation: assetKind === 'external_dependency' ? 'references_external_dependency' : 'serves_client_asset',
        state: assetKind === 'external_dependency' ? 'static_reference' : 'observed',
        confidence: assetKind === 'external_dependency' ? 0.82 : 0.96,
        basis:
          assetKind === 'external_dependency'
            ? 'HTML asset reference; external origin was not requested or tested'
            : 'same-scope client asset was fetched through scoped recon',
      });
    }

    const references = Array.isArray(asset.route_references) ? asset.route_references : [];
    for (const route of references) {
      const referencedEndpointId = endpointNodeByRoute.get(endpointKey('GET', route));
      if (!referencedEndpointId) continue;
      addEdge(edges, {
        from: id,
        to: referencedEndpointId,
        relation: asset.is_source_map ? 'references_route_from_source_map' : 'references_route_from_javascript',
        state: 'static_reference',
        confidence: 0.82,
        basis: 'route string found in the fetched client asset; runtime request is not implied',
      });
    }

    for (const reference of asList(asset.api_references)) {
      const referencedEndpointId = endpointNodeByRoute.get(endpointKey(reference?.method || 'GET', reference?.url));
      if (!referencedEndpointId) continue;
      addEdge(edges, {
        from: id,
        to: referencedEndpointId,
        relation: 'references_api_request',
        state: 'static_reference',
        confidence: 0.9,
        basis: `static ${reference?.kind || 'request'} reference; runtime request is not implied`,
      });
    }

    for (const parentUrl of asList(asset.referenced_by)) {
      const parentId = clientAssetIds.get(String(parentUrl));
      if (!parentId || parentId === id) continue;
      addEdge(edges, {
        from: parentId,
        to: id,
        relation: 'loads_client_asset',
        state: 'static_reference',
        confidence: 0.9,
        basis: 'same-scope script, worker or manifest reference; recon fetch is recorded separately',
      });
    }

    for (const reference of asList(asset.asset_references)) {
      const referencedId = clientAssetIds.get(String(reference?.url || ''));
      if (!referencedId) continue;
      addEdge(edges, {
        from: id,
        to: referencedId,
        relation: String(reference?.kind || '').includes('worker') ? 'references_worker' : 'references_client_asset',
        state: 'static_reference',
        confidence: 0.9,
        basis: 'bundle reference; execution and runtime loading are not implied',
      });
    }
    for (const origin of asList(asset.external_origins)) {
      const externalId = `external_origin:${encodeURIComponent(String(origin))}`;
      addNode(nodes, {
        id: externalId,
        kind: 'external_dependency',
        label: String(origin),
        scope: 'not_tested',
        state: 'static_reference',
      });
      addEdge(edges, {
        from: id,
        to: externalId,
        relation: 'references_external_origin',
        state: 'static_reference',
        confidence: 0.82,
        basis: 'external URL string found in client code; origin was not requested or tested',
      });
    }
    for (const reference of asList(asset.protocol_references)) {
      const protocolId = `protocol_reference:${encodeURIComponent(String(reference?.url || ''))}`;
      addNode(nodes, {
        id: protocolId,
        kind: 'websocket_reference',
        label: String(reference?.url || 'WebSocket reference'),
        protocol: reference?.protocol || null,
        scope: 'source_reference_only',
        state: 'static_reference',
      });
      addEdge(edges, {
        from: id,
        to: protocolId,
        relation: 'references_protocol_endpoint',
        state: 'static_reference',
        confidence: 0.85,
        basis: 'WebSocket constructor found in client code; no handshake was made',
      });
    }
    for (const source of asList(asset.client_sources)) {
      const sourceId = `client_source:${encodeURIComponent(String(source))}`;
      addNode(nodes, { id: sourceId, kind: 'client_input_source', label: String(source), state: 'static_reference' });
      addEdge(edges, {
        from: sourceId,
        to: id,
        relation: 'may_read_client_input',
        state: 'static_reference',
        confidence: 0.75,
        basis: 'source pattern found in the fetched bundle; no data flow or exploit is asserted',
      });
    }
    for (const sink of asList(asset.client_sinks)) {
      const sinkId = `client_sink:${encodeURIComponent(String(sink))}`;
      addNode(nodes, { id: sinkId, kind: 'client_output_sink', label: String(sink), state: 'static_reference' });
      addEdge(edges, {
        from: id,
        to: sinkId,
        relation: 'may_write_to_client_sink',
        state: 'static_reference',
        confidence: 0.75,
        basis: 'sink pattern found in the fetched bundle; taint flow and execution are not established',
      });
    }
  }

  const authResultsByLabel = new Map(asList(targetProfile.auth_results).map((row) => [String(row.label || ''), row]));
  const identityNodes = new Map();
  for (const profile of asList(surface.authProfiles)) {
    const label = String(profile.label || 'unnamed');
    const result = authResultsByLabel.get(label) || {};
    const id = `identity:${encodeURIComponent(label)}`;
    identityNodes.set(label, id);
    addNode(nodes, {
      id,
      kind: 'test_identity',
      label,
      role: profile.role || label,
      status: result.status || profile.status || 'not_attempted',
      scope: 'controlled_test_identity',
    });
  }
  for (const origin of asList(targetProfile.auth_origins)) {
    let host = '';
    try {
      host = new URL(String(origin)).hostname.toLowerCase();
    } catch {
      continue;
    }
    const id = `identity_provider:${encodeURIComponent(host)}`;
    addNode(nodes, {
      id,
      kind: 'identity_provider',
      label: host,
      url: String(origin),
      scope: 'visit_only',
    });
    addNode(nodes, {
      id: `auth_redirect:${encodeURIComponent(host)}`,
      kind: 'authentication_redirect',
      label: `Observed auth redirect · ${host}`,
      providerId: id,
      state: 'observed',
      scope: 'visit_only',
    });
    addEdge(edges, {
      from: `auth_redirect:${encodeURIComponent(host)}`,
      to: id,
      relation: 'uses_identity_provider',
      state: 'observed',
      confidence: 0.95,
      basis: 'authentication origin recorded by recon; no target host association was persisted',
    });
  }

  for (const [index, controlled] of controlledObjects.entries()) {
    const url = String(controlled.url || '');
    const method = String(controlled.method || 'GET').toUpperCase();
    const routeKey = endpointKey(method, url);
    const endpointId = endpointNodeByRoute.get(routeKey);
    const id = `controlled_object:${index}:${encodeURIComponent(routeKey)}`;
    addNode(nodes, {
      id,
      kind: 'controlled_test_object',
      label: `Operator-supplied test object · ${method} ${redactUrl(url)}`,
      method,
      url: redactUrl(url),
      ownerLabel: controlled.owner_label || controlled.ownerLabel || null,
      attackerLabel: controlled.attacker_label || controlled.attackerLabel || null,
      propertyName: controlled.property_name || controlled.propertyName || null,
      markerConfigured: Boolean(controlled.markerConfigured),
      state: 'configured',
      scope: 'operator_supplied_controlled_fixture',
    });
    if (endpointId) {
      addEdge(edges, {
        from: id,
        to: endpointId,
        relation: 'configured_for_endpoint',
        state: 'configured',
        confidence: 1,
        basis: 'operator supplied the exact in-scope route for controlled-object comparison',
      });
    }
    const ownerId = identityNodes.get(String(controlled.owner_label || controlled.ownerLabel || ''));
    if (ownerId) {
      addEdge(edges, {
        from: ownerId,
        to: id,
        relation: 'configured_owner_identity',
        state: 'configured',
        confidence: 1,
        basis: 'operator designated this controlled fixture owner',
      });
    }
    const attackerId = identityNodes.get(String(controlled.attacker_label || controlled.attackerLabel || ''));
    if (attackerId) {
      addEdge(edges, {
        from: attackerId,
        to: id,
        relation: 'configured_comparison_identity',
        state: 'configured',
        confidence: 1,
        basis: 'operator designated this second controlled test identity',
      });
    }
  }

  for (const endpoint of endpoints) {
    const id = endpointNodeById.get(String(endpoint.id));
    for (const label of asList(endpoint.authProfiles)) {
      const identityId = identityNodes.get(String(label));
      if (!identityId) continue;
      addEdge(edges, {
        from: identityId,
        to: id,
        relation: 'associated_with_endpoint',
        state: 'observed',
        confidence: 0.98,
        basis: 'endpoint was observed with this test identity',
      });
    }
  }

  for (const [index, transition] of asList(targetProfile.workflow_transitions).entries()) {
    const id = `workflow:${index}:${encodeURIComponent(transition.kind || 'step')}`;
    addNode(nodes, {
      id,
      kind: 'workflow_transition',
      label: transition.kind || 'observed transition',
      method: transition.method || 'GET',
      role: transition.role || null,
      fromUrl: transition.from_url || null,
      toUrl: transition.to_url || null,
      state: 'observed',
    });
    const fromId = endpointNodeByRoute.get(endpointKey(transition.method, transition.from_url));
    const toId = endpointNodeByRoute.get(endpointKey(transition.method, transition.to_url));
    if (fromId) {
      addEdge(edges, {
        from: fromId,
        to: id,
        relation: 'starts_workflow_transition',
        state: 'observed',
        confidence: 0.95,
        basis: 'browser-observed navigation or request',
      });
    }
    if (toId) {
      addEdge(edges, {
        from: id,
        to: toId,
        relation: 'leads_to_endpoint',
        state: 'observed',
        confidence: 0.95,
        basis: 'browser-observed navigation or request',
      });
    }
    const identityId = identityNodes.get(String(transition.auth_profile || ''));
    if (identityId) {
      addEdge(edges, {
        from: identityId,
        to: id,
        relation: 'observed_in_workflow',
        state: 'observed',
        confidence: 0.95,
        basis: 'test identity context',
      });
    }
  }

  for (const task of tasks) {
    const taskId = `hypothesis:${task.id}`;
    addNode(nodes, {
      id: taskId,
      kind: 'test_hypothesis',
      label: `${task.vulnClass} · ${task.role || task.authProfile || 'Unauthenticated'}`,
      vulnerabilityClass: task.vulnClass,
      state: task.state,
      attempts: task.attempts || 0,
      endpointId: task.endpointId || null,
      summary: task.summary || null,
    });
    const endpointId = endpointNodeById.get(String(task.endpointId));
    if (endpointId) {
      addEdge(edges, {
        from: endpointId,
        to: taskId,
        relation: 'tested_by_hypothesis',
        state: task.state,
        confidence: 1,
        basis: 'persisted route/class/identity campaign task',
      });
    }
    const identityId = identityNodes.get(String(task.authProfile || ''));
    if (identityId) {
      addEdge(edges, {
        from: identityId,
        to: taskId,
        relation: 'task_identity',
        state: task.state,
        confidence: 1,
        basis: 'persisted campaign task identity',
      });
    }
    if (task.vulnerabilityId) {
      const findingId = `finding:${task.vulnerabilityId}`;
      addNode(nodes, {
        id: findingId,
        kind: 'finding',
        label: `Finding ${task.vulnerabilityId}`,
        status: 'recorded',
        vulnerabilityId: task.vulnerabilityId,
      });
      addEdge(edges, {
        from: taskId,
        to: findingId,
        relation: 'produced_recorded_finding',
        state: 'linked',
        confidence: 1,
        basis: 'database vulnerability link',
      });
    }

    for (const artifact of asList(task.evidenceArtifacts)) {
      if (!artifact || typeof artifact !== 'object' || !artifact.id) continue;
      const evidenceId = `evidence:${artifact.id}`;
      addNode(nodes, {
        id: evidenceId,
        kind: 'evidence',
        label: artifact.label || artifact.kind || `Evidence ${artifact.id}`,
        status: artifact.status || 'indexed',
        sha256: artifact.sha256 || null,
      });
      addEdge(edges, {
        from: taskId,
        to: evidenceId,
        relation: 'has_indexed_evidence',
        state: artifact.status || 'indexed',
        confidence: 1,
        basis: 'backend evidence response linked to campaign task',
      });
    }

    const artifacts = [task.candidateArtifact, task.execution?.traceArtifact];
    for (const candidate of asList(task.candidateDiagnostics)) {
      artifacts.push(candidate.evidenceArtifact);
    }
    for (const artifact of artifacts) {
      if (!artifact || typeof artifact !== 'object' || !artifact.relativePath) continue;
      const evidenceId = `evidence:${artifact.id || artifact.relativePath}`;
      addNode(nodes, {
        id: evidenceId,
        kind: 'evidence',
        label: artifact.relativePath,
        status: 'captured',
        sha256: artifact.sha256 || null,
        relativePath: artifact.relativePath,
      });
      addEdge(edges, {
        from: taskId,
        to: evidenceId,
        relation: 'has_captured_evidence',
        state: 'captured',
        confidence: 1,
        basis: 'indexed task evidence reference',
      });
    }
  }

  const nodeRows = [...nodes.values()];
  const edgeRows = [...edges.values()];
  const counts = nodeRows.reduce((summary, node) => {
    summary[node.kind] = (summary[node.kind] || 0) + 1;
    return summary;
  }, {});
  return {
    schemaVersion: 1,
    counts: { ...counts, relationships: edgeRows.length },
    nodes: nodeRows,
    edges: edgeRows,
  };
}
