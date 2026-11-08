import { describe, expect, it } from 'vitest';
import { detectIocType, hashAlgo, iocTypeLabel, refang } from './ioc';

describe('IOC type detection', () => {
  it.each([
    ['198.51.100.23', 'ip'],
    ['10.0.0.1', 'ip'],
    ['2001:db8::1', 'ip'],
    ['::1', 'ip'],
    ['login-acme-secure.example', 'domain'],
    ['sub.evil.co.uk', 'domain'],
    ['https://login-acme-secure.example/owa?x=1', 'url'],
    ['9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08', 'file_hash'],
    ['d41d8cd98f00b204e9800998ecf8427e', 'file_hash'],
    ['da39a3ee5e6b4b0d3255bfef95601890afd80709', 'file_hash'],
    ['CVE-2020-1472', 'cve'],
    ['cve-2021-44228', 'cve'],
    ['T1059', 'technique'],
    ['T1059.001', 'technique'],
  ])('%s is detected as %s', (input, type) => {
    expect(detectIocType(input)).toBe(type);
  });

  it('handles defanged indicators', () => {
    expect(refang('198[.]51[.]100[.]23')).toBe('198.51.100.23');
    expect(detectIocType('198[.]51[.]100[.]23')).toBe('ip');
    expect(detectIocType('hxxps://evil[.]example/path')).toBe('url');
    expect(detectIocType('evil(.)example')).toBe('domain');
  });

  it('returns unknown for things that are not indicators', () => {
    expect(detectIocType('')).toBe('unknown');
    expect(detectIocType('hello world')).toBe('unknown');
    expect(detectIocType('999.1.1.1')).toBe('unknown');
    expect(detectIocType('abc123')).toBe('unknown');
    expect(detectIocType('T12')).toBe('unknown');
  });

  it('names the hash algorithm by length', () => {
    expect(hashAlgo('d41d8cd98f00b204e9800998ecf8427e')).toBe('MD5');
    expect(hashAlgo('9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08')).toBe('SHA-256');
  });
});

describe('IOC type labels', () => {
  it('has a plain label for every type the detector can return, including "unknown"', () => {
    for (const sample of ['203.0.113.7', 'example.org', 'https://example.org/a', 'd41d8cd98f00b204e9800998ecf8427e', 'CVE-2024-3094', 'T1059', 'zzz zzz']) {
      expect(iocTypeLabel[detectIocType(sample)], sample).toBeTruthy();
    }
    expect(iocTypeLabel.unknown).toBe('Unrecognised');
    expect(iocTypeLabel.file_hash).toBe('File hash');
  });
});
