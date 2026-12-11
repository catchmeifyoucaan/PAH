import { describe, expect, it } from 'vitest';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { ApiError } from '../api/client.js';
import { ScanLaunchDialog, domainScopeEntries, scanLaunchChoiceRequired } from './CreateScan.jsx';

describe('domain target scope', () => {
  it('treats a domain as apex plus its wildcard subdomains', () => {
    expect(domainScopeEntries('Example.com')).toEqual(['example.com', '*.example.com']);
  });

  it('preserves an explicit wildcard without turning it into a literal host', () => {
    expect(domainScopeEntries('*.Example.com')).toEqual(['*.example.com']);
  });
});

describe('scan launch choice', () => {
  it('recognizes only the structured active-scan conflict', () => {
    expect(
      scanLaunchChoiceRequired(
        new ApiError('Choose a launch policy.', 409, [{ field: 'launchPolicy', message: 'Choose one.' }])
      )
    ).toBe(true);
    expect(scanLaunchChoiceRequired(new ApiError('Conflict.', 409))).toBe(false);
    expect(
      scanLaunchChoiceRequired(
        new ApiError('Choose a launch policy.', 422, [{ field: 'launchPolicy', message: 'Choose one.' }])
      )
    ).toBe(false);
  });

  it('offers concurrent-pool and queued launch choices when capacity is full', () => {
    const html = renderToStaticMarkup(
      createElement(ScanLaunchDialog, {
        onClose: () => {},
        onChoose: () => {},
      })
    );

    expect(html).toContain('Concurrent scan capacity is full');
    expect(html).toContain('Join concurrent pool');
    expect(html).toContain('Queue behind active scans');
    expect(html).toContain('next available concurrent slot');
  });
});
