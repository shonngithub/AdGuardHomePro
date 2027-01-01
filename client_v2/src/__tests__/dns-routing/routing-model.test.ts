import { describe, expect, it } from 'vitest';

import {
    addRule,
    formatRule,
    exportRouting,
    importRouting,
    moveRule,
    normalizeRouting,
    parseRule,
    referenced,
    removeEntry,
    replaceEntry,
    validName,
    validRules,
    validProxyAddress,
    validProxyUpstreams,
} from 'panel/components/DnsSettings/routingModel';

const fixture = () =>
    normalizeRouting({
        enabled: true,
        default_policy: 'legacy',
        groups: { domestic: { upstreams: ['223.5.5.5'] }, foreign: { upstreams: ['192.168.1.2:1053'] } },
        policies: { smart: ['DOMAIN-SUFFIX,google.com,foreign', 'MATCH,domestic'] },
        clients: { '192.168.1.10': 'smart' },
        providers: { china: { format: 'geosite', path: '/rules/geosite.dat', category: 'cn' } },
    });

describe('DNS routing configuration editor', () => {
    it('normalizes null maps in an existing disabled configuration', () => {
        expect(normalizeRouting({ groups: null, clients: null })).toEqual({
            enabled: false,
            default_policy: 'legacy',
            groups: {},
            policies: {},
            clients: {},
            providers: {},
        });
    });

    it('round-trips all routing settings and rejects unrelated or malformed backups', () => {
        const config = fixture();
        expect(importRouting(exportRouting(config))).toEqual(config);
        expect(() => importRouting('{}')).toThrow();
        expect(() => importRouting(JSON.stringify({ ...config, groups: [] }))).toThrow();
        expect(() => importRouting(JSON.stringify({ ...config, extra: true }))).toThrow();
        expect(() => importRouting(JSON.stringify({ ...config, clients: { phone: 'missing' } }))).toThrow();
        expect(() => importRouting(JSON.stringify({ ...config, policies: { smart: ['MATCH,missing'] } }))).toThrow();
        expect(() => importRouting(JSON.stringify({ ...config, groups: { bad: { upstreams: 1 } } }))).toThrow();
    });

    it('preserves commas in regular expressions and MATCH rules', () => {
        for (const line of ['DOMAIN-REGEX,^x{1,3}\\.org$,foreign', 'MATCH,domestic']) {
            expect(formatRule(parseRule(line))).toBe(line);
        }
    });

    it('adds before MATCH and reorders without mutating the original', () => {
        const rules = fixture().policies.smart.map(parseRule);
        const added = addRule(rules, 'foreign');
        expect(added.map((r) => r.kind)).toEqual(['DOMAIN-SUFFIX', 'DOMAIN-SUFFIX', 'MATCH']);
        expect(moveRule(added, 1, -1)[0]).toBe(added[1]);
        expect(rules).toHaveLength(2);
    });

    it('requires a known group, provider and final MATCH', () => {
        const config = fixture();
        expect(validRules(config, config.policies.smart.map(parseRule))).toBe(true);
        expect(validRules(config, ['GEOSITE,china,domestic', 'MATCH,foreign'].map(parseRule))).toBe(true);
        expect(validRules(config, ['GEOSITE,missing,domestic', 'MATCH,foreign'].map(parseRule))).toBe(false);
        expect(validRules(config, ['MATCH,missing'].map(parseRule))).toBe(false);
        expect(validRules(config, ['MATCH,domestic', 'DOMAIN,example.org,foreign'].map(parseRule))).toBe(false);
    });

    it('prevents duplicate or reserved names and detects references', () => {
        const config = fixture();
        expect(validName(config, 'groups', 'legacy')).toBe(false);
        expect(validName(config, 'groups', 'foreign')).toBe(false);
        expect(referenced(config, 'groups', 'foreign')).toBe(true);
        expect(referenced(config, 'policies', 'smart')).toBe(true);
        expect(referenced(config, 'providers', 'china')).toBe(false);
    });

    it('accepts only explicit proxy IPs and HTTPS upstreams', () => {
        expect(validProxyAddress('192.168.0.2:7890')).toBe(true);
        expect(validProxyAddress('[::1]:7890')).toBe(true);
        expect(validProxyAddress('clash.lan:7890')).toBe(false);
        expect(validProxyAddress('192.168.0.2:0')).toBe(false);
        expect(validProxyUpstreams('https://dns.google/dns-query', true)).toBe(true);
        expect(validProxyUpstreams('https://dns.google/dns-query\nh3://dns.google', true)).toBe(false);
        expect(validProxyUpstreams('8.8.8.8', false)).toBe(false);
        expect(validProxyUpstreams('', false)).toBe(true);
    });

    it('preserves untouched configuration and does not mutate the saved snapshot', () => {
        const config = fixture();
        const next = replaceEntry(config, 'groups', 'new', { upstreams: ['1.1.1.1'] });
        expect(next.clients).toEqual(config.clients);
        expect(Object.keys(config.groups)).toEqual(['domestic', 'foreign']);
        expect(removeEntry(next, 'groups', 'new')).toEqual(config);
    });
});
