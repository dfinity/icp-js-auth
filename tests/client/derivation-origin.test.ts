import { describe, expect, it } from 'vitest';
import { parseDerivationOriginFile } from '../../src/client/derivation-origin.ts';

describe('parseDerivationOriginFile', () => {
  it.each([
    ['https://example.com', 'https://example.com'],
    ['https://example.com/', 'https://example.com'],
    ['  https://example.com\n', 'https://example.com'],
    ['https://example.com:8443', 'https://example.com:8443'],
  ])('declares the origin in %j', (text, expectedOrigin) => {
    expect(parseDerivationOriginFile(text)).toBe(expectedOrigin);
  });

  it.each([
    [''],
    ['example.com'],
    ['https://example.com/path'],
    ['https://example.com/a/..'],
    ['https://example.com?query=1'],
    ['https://example.com#fragment'],
    ['https://@example.com'],
    ['https://example.com\nhttps://other.example.com'],
    ['<!doctype html><html></html>'],
  ])('declares nothing in %j', (text) => {
    expect(parseDerivationOriginFile(text)).toBeUndefined();
  });
});
