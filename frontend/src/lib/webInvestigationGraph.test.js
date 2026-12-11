import { describe, expect, it } from 'vitest';
import { buildWebInvestigationGraph } from './webInvestigationGraph.js';

describe('buildWebInvestigationGraph', () => {
  it('links route provenance, identities, workflows, hypotheses, findings, and evidence', () => {
    const graph = buildWebInvestigationGraph(
      {
        targets: [
          { id: '1', value: 'app.example.test', state: 'attackable', source: 'subfinder', tech: ['Next.js'] },
          { id: '2', value: 'api.example.test', state: 'attackable', source: 'httpx', tech: ['Next.js'] },
        ],
        endpoints: [
          {
            id: '10',
            targetId: '1',
            method: 'GET',
            url: 'https://app.example.test/api/users?userId=',
            params: ['userId'],
            source: 'javascript',
            responseStatus: 200,
          },
          {
            id: '11',
            targetId: '1',
            method: 'GET',
            url: 'https://app.example.test/login',
            source: 'browser',
            responseStatus: 200,
            authProfiles: ['buyer'],
          },
          {
            id: '12',
            targetId: '2',
            method: 'GET',
            url: 'https://api.example.test/v1/orders',
            source: 'openapi',
          },
        ],
        authProfiles: [
          { label: 'buyer', role: 'customer', status: 'ready' },
          { label: 'analyst', role: 'support', status: 'ready' },
        ],
        targetSpec: {
          controlled_test_objects: [
            {
              url: 'https://app.example.test/api/users?userId=synthetic-123',
              owner_label: 'buyer',
              attacker_label: 'analyst',
              markerConfigured: true,
            },
          ],
        },
        targetProfile: {
          javascript_assets: [
            {
              host: 'app.example.test',
              url: 'https://app.example.test/assets/app.js',
              sha256: 'asset-hash',
              route_references: ['https://app.example.test/api/users?userId='],
            },
          ],
          auth_origins: ['https://login.identity.test/authorize'],
          auth_results: [{ label: 'buyer', status: 'authenticated' }],
          workflow_transitions: [
            {
              kind: 'login_redirect',
              method: 'GET',
              from_url: 'https://app.example.test/login',
              to_url: 'https://app.example.test/api/users?userId=',
              auth_profile: 'buyer',
              role: 'customer',
            },
          ],
        },
      },
      {
        tasks: [
          {
            id: 'task-1',
            endpointId: '10',
            vulnClass: 'idor',
            authProfile: 'buyer',
            state: 'done',
            attempts: 1,
            vulnerabilityId: '42',
            candidateArtifact: { id: '88', relativePath: 'evidence/candidate.json', sha256: 'proof-hash' },
            execution: { traceArtifact: { id: '89', relativePath: 'evidence/trace.json', sha256: 'trace-hash' } },
          },
        ],
      }
    );

    const nodeKinds = graph.nodes.map((node) => node.kind);
    expect(nodeKinds).toContain('product_hypothesis');
    expect(nodeKinds).toContain('object_type_hypothesis');
    expect(nodeKinds).toContain('client_asset');
    expect(nodeKinds).toContain('workflow_transition');
    expect(nodeKinds).toContain('test_hypothesis');
    expect(nodeKinds).toContain('finding');
    expect(nodeKinds).toContain('controlled_test_object');
    expect(graph.nodes.filter((node) => node.kind === 'evidence')).toHaveLength(2);

    expect(graph.edges.some((edge) => edge.relation === 'references_route_from_javascript')).toBe(true);
    expect(graph.edges.some((edge) => edge.relation === 'may_reference_object' && edge.state === 'inferred')).toBe(
      true
    );
    expect(graph.edges.some((edge) => edge.relation === 'produced_recorded_finding')).toBe(true);
    expect(graph.edges.some((edge) => edge.relation === 'has_captured_evidence')).toBe(true);
    expect(graph.edges.some((edge) => edge.relation === 'configured_owner_identity')).toBe(true);
    expect(graph.edges.some((edge) => edge.relation === 'configured_comparison_identity')).toBe(true);
    expect(graph.edges.some((edge) => edge.state === 'inferred' && edge.relation === 'may_serve_same_product')).toBe(
      true
    );

    const provider = graph.nodes.find((node) => node.kind === 'identity_provider');
    expect(provider.scope).toBe('visit_only');
    expect(graph.edges.some((edge) => edge.from === 'host:1' && edge.to === provider.id)).toBe(false);
    const controlledObject = graph.nodes.find((node) => node.kind === 'controlled_test_object');
    expect(controlledObject.url).toBe('https://app.example.test/api/users?userId=');
    expect(controlledObject.label).not.toContain('synthetic-123');
  });

  it('keeps malformed and out-of-scope records from widening or breaking the graph', () => {
    const graph = buildWebInvestigationGraph({
      targets: [{ id: '1', value: 'app.example.test', state: 'attackable' }],
      endpoints: [{ id: 'bad', targetId: 'missing', method: 'GET', url: 'not a URL', source: 'openapi' }],
      targetProfile: {
        javascript_assets: [
          {
            host: 'outside.example.net',
            url: 'https://outside.example.net/app.js',
            route_references: ['https://outside.example.net/api/private'],
          },
        ],
        auth_origins: ['not a URL'],
      },
    });

    expect(graph.nodes.some((node) => node.kind === 'endpoint' && node.scope === 'unknown')).toBe(true);
    expect(graph.nodes.some((node) => node.kind === 'identity_provider')).toBe(false);
    expect(graph.edges.some((edge) => edge.relation === 'references_route_from_javascript')).toBe(false);
  });

  it('shows versioned client analysis while keeping static leads distinct from runtime observations', () => {
    const graph = buildWebInvestigationGraph({
      targets: [{ id: '1', value: 'app.example.test', state: 'attackable' }],
      endpoints: [
        {
          id: '10',
          targetId: '1',
          method: 'POST',
          url: 'https://app.example.test/api/orders?orderId=',
          source: 'javascript',
        },
        {
          id: '11',
          targetId: '1',
          method: 'GET',
          url: 'https://app.example.test/app',
          source: 'web_manifest',
        },
      ],
      targetProfile: {
        javascript_analysis_version: 2,
        javascript_assets: [
          {
            url: 'https://app.example.test/assets/main.js',
            host: 'app.example.test',
            sha256: 'main-hash',
            analysis_version: 2,
            asset_kind: 'javascript',
            route_references: ['https://app.example.test/api/orders?orderId='],
            api_references: [
              {
                url: 'https://app.example.test/api/orders?orderId=',
                method: 'POST',
                kind: 'request_constructor',
              },
            ],
            asset_references: [{ url: 'https://app.example.test/assets/worker.js', kind: 'worker' }],
            external_origins: ['https://metrics.example.net'],
            protocol_references: [{ url: 'wss://app.example.test/events', protocol: 'wss', state: 'static_reference' }],
            client_sources: ['location.search'],
            client_sinks: ['innerHTML'],
          },
          {
            url: 'https://app.example.test/assets/worker.js',
            host: 'app.example.test',
            sha256: 'worker-hash',
            analysis_version: 2,
            asset_kind: 'worker',
            referenced_by: ['https://app.example.test/assets/main.js'],
          },
          {
            url: 'https://app.example.test/site.webmanifest',
            host: 'app.example.test',
            sha256: 'manifest-hash',
            asset_kind: 'web_manifest',
            route_references: ['https://app.example.test/app'],
          },
        ],
      },
    });

    const nodeKinds = graph.nodes.map((node) => node.kind);
    expect(nodeKinds).toContain('worker_script');
    expect(nodeKinds).toContain('web_manifest');
    expect(nodeKinds).toContain('client_input_source');
    expect(nodeKinds).toContain('client_output_sink');
    expect(nodeKinds).toContain('websocket_reference');
    expect(nodeKinds).toContain('external_dependency');
    expect(
      graph.edges.some((edge) => edge.relation === 'references_api_request' && edge.state === 'static_reference')
    ).toBe(true);
    expect(
      graph.edges.some((edge) => edge.relation === 'loads_client_asset' && edge.state === 'static_reference')
    ).toBe(true);
    expect(
      graph.edges.some((edge) => edge.relation === 'references_external_origin' && edge.state === 'static_reference')
    ).toBe(true);
    expect(
      graph.edges.some((edge) => edge.relation === 'references_protocol_endpoint' && edge.state === 'static_reference')
    ).toBe(true);
    expect(graph.nodes.find((node) => node.kind === 'external_dependency')?.scope).toBe('not_tested');
  });
});
