export type Group = {
    source?: 'inherit' | 'custom';
    proxy?: string;
    upstreams?: string[];
    fallbacks?: string[];
};
export type Provider = {
    path?: string;
    url?: string;
    update_interval_hours?: number;
    format: string;
    behavior?: string;
    category?: string;
};
export type ProviderStatus = { count: number; updated_at: string; error?: string };
export type RoutingConfig = {
    enabled: boolean;
    default_policy: string;
    groups: Record<string, Group>;
    policies: Record<string, string[]>;
    clients: Record<string, string>;
    providers: Record<string, Provider>;
};
export type Rule = { kind: string; operand: string; group: string };
export type Collection = 'groups' | 'policies' | 'clients' | 'providers';

export const RULE_KINDS = [
    'DOMAIN',
    'DOMAIN-SUFFIX',
    'DOMAIN-KEYWORD',
    'DOMAIN-REGEX',
    'GEOSITE',
    'RULE-SET',
    'MATCH',
];

export const normalizeRouting = (raw: Record<string, unknown>): RoutingConfig => ({
    enabled: raw.enabled === true,
    default_policy: (raw.default_policy as string) || 'legacy',
    groups: (raw.groups as RoutingConfig['groups']) ?? {},
    policies: (raw.policies as RoutingConfig['policies']) ?? {},
    clients: (raw.clients as RoutingConfig['clients']) ?? {},
    providers: (raw.providers as RoutingConfig['providers']) ?? {},
});

export const parseRule = (line: string): Rule => {
    const first = line.indexOf(',');
    const last = line.lastIndexOf(',');
    const kind = (first < 0 ? line : line.slice(0, first)).trim();
    return {
        kind,
        operand: kind !== 'MATCH' && last > first ? line.slice(first + 1, last).trim() : '',
        group: first < 0 ? '' : line.slice(last + 1).trim(),
    };
};

export const formatRule = (rule: Rule): string =>
    rule.kind === 'MATCH'
        ? `MATCH,${rule.group}`
        : `${rule.kind},${rule.operand.trim()},${rule.group}`;

export const splitLines = (value: string): string[] =>
    value
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter(Boolean);

export const validProxyAddress = (address: string): boolean => {
    const value = address.trim();
    if (!/^(?:\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-fA-F:.]+\]):\d+$/.test(value)) return false;
    const port = Number(value.slice(value.lastIndexOf(':') + 1));
    if (port < 1 || port > 65535) return false;
    try {
        const parsed = new URL(`http://${value}`);
        return parsed.hostname !== '0.0.0.0' && parsed.hostname !== '[::]';
    } catch {
        return false;
    }
};

export const validProxyUpstreams = (value: string, required: boolean): boolean => {
    const raw = splitLines(value);
    const lines = raw.filter((line) => !line.startsWith('#'));
    return (!(required || raw.length > 0) || lines.length > 0) && lines.every((line) => {
        try {
            const parsed = new URL(line);
            return parsed.protocol === 'https:' && !!parsed.hostname &&
                !parsed.username && !parsed.password && !parsed.hash;
        } catch {
            return false;
        }
    });
};

export const moveRule = (rules: Rule[], index: number, offset: number): Rule[] => {
    const target = index + offset;
    if (target < 0 || target >= rules.length) return rules;
    const result = [...rules];
    [result[index], result[target]] = [result[target], result[index]];
    return result;
};

export const addRule = (rules: Rule[], group: string): Rule[] => {
    const result = [...rules];
    const end = result.findIndex((rule) => rule.kind === 'MATCH');
    result.splice(end < 0 ? result.length : end, 0, { kind: 'DOMAIN-SUFFIX', operand: '', group });
    return result;
};

export const isProviderRule = (kind: string): boolean => kind === 'GEOSITE' || kind === 'RULE-SET';

export const own = (record: object, name: string): boolean => Object.hasOwn(record, name);

export const validName = (
    config: RoutingConfig,
    collection: Collection,
    name: string,
    existing?: string,
): boolean =>
    !!name.trim() &&
    (collection === 'clients' || !name.includes(',')) &&
    ((collection !== 'groups' && collection !== 'policies') || name !== 'legacy') &&
    (name === existing || !own(config[collection], name));

export const validRules = (config: RoutingConfig, rules: Rule[]): boolean =>
    rules.length > 0 &&
    rules[rules.length - 1].kind === 'MATCH' &&
    rules.every(
        (rule, index) =>
            RULE_KINDS.includes(rule.kind) &&
            own(config.groups, rule.group) &&
            (rule.kind === 'MATCH'
                ? index === rules.length - 1
                : !!rule.operand.trim() &&
                  (!isProviderRule(rule.kind) || own(config.providers, rule.operand.trim()))),
    );

export const referenced = (config: RoutingConfig, collection: Collection, id: string): boolean => {
    if (collection === 'policies') {
        return config.default_policy === id || Object.values(config.clients).includes(id);
    }
    if (collection === 'groups' || collection === 'providers') {
        return Object.values(config.policies).some((lines) =>
            lines.some((line) => {
                const r = parseRule(line);
                return collection === 'groups'
                    ? r.group === id
                    : isProviderRule(r.kind) && r.operand === id;
            }),
        );
    }
    return false;
};

export const replaceEntry = <K extends Collection>(
    config: RoutingConfig,
    collection: K,
    name: string,
    value: RoutingConfig[K][string],
    existing?: string,
): RoutingConfig => {
    const items = { ...config[collection] };
    if (existing !== undefined && existing !== name) delete items[existing];
    return { ...config, [collection]: { ...items, [name]: value } };
};

export const removeEntry = (
    config: RoutingConfig,
    collection: Collection,
    name: string,
): RoutingConfig => {
    const items = { ...config[collection] };
    delete items[name];
    return { ...config, [collection]: items };
};

/** Import only the DNS routing section, not an entire AdGuardHome backup. */
export const MAX_ROUTING_IMPORT_BYTES = 2 * 1024 * 1024;

const isRecord = (value: unknown): value is Record<string, unknown> =>
    value !== null && typeof value === 'object' && !Array.isArray(value);

const isStrings = (value: unknown): value is string[] =>
    Array.isArray(value) && value.every((item) => typeof item === 'string');

const matchesFields = (value: unknown, fields: Record<string, (v: unknown) => boolean>): boolean =>
    isRecord(value) && Object.entries(value).every(([key, item]) =>
        Object.hasOwn(fields, key) && fields[key](item));

const isString = (value: unknown): value is string => typeof value === 'string';

export const exportRouting = (config: RoutingConfig): string => JSON.stringify(config, null, 2) + '\n';

export const importRouting = (text: string): RoutingConfig => {
    const raw: unknown = JSON.parse(text.replace(/^\uFEFF/, ''));
    const fail = () => { throw new Error('Invalid DNS routing configuration'); };
    if (!isRecord(raw) || typeof raw.enabled !== 'boolean' || !isString(raw.default_policy) ||
        !isRecord(raw.groups) || !isRecord(raw.policies) ||
        !isRecord(raw.clients) || !isRecord(raw.providers) ||
        Object.keys(raw).some((key) => ![
            'enabled', 'default_policy', 'groups', 'policies', 'clients', 'providers',
        ].includes(key))) return fail();

    if (Object.keys(raw.groups).length > 32 ||
        !Object.values(raw.groups).every((group) => matchesFields(group, {
            source: (v) => v === '' || v === 'custom' || v === 'inherit',
            proxy: isString, upstreams: isStrings, fallbacks: isStrings,
        })) ||
        !Object.values(raw.providers).every((provider) => isRecord(provider) &&
            isString(provider.format) && matchesFields(provider, {
                path: isString, url: isString, format: isString, behavior: isString, category: isString,
                update_interval_hours: (v) => typeof v === 'number' && Number.isInteger(v) && v >= 0,
            })) ||
        !Object.values(raw.policies).every(isStrings) ||
        !Object.values(raw.clients).every(isString)) return fail();

    const config = normalizeRouting(raw);
    const policyExists = (name: string) => name === 'legacy' || own(config.policies, name);
    if (!policyExists(config.default_policy) || !Object.values(config.clients).every(policyExists) ||
        !Object.values(config.policies).every((rules) => validRules(config, rules.map(parseRule)))) return fail();

    return config;
};
