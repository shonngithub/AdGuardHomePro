import { createSignal, createUniqueId, Index, Show, Switch, Match, untrack } from 'solid-js';

import intl from 'panel/common/intl';
import { Input } from 'panel/common/controls/Input';
import { Select } from 'panel/common/controls/Select';
import { Textarea } from 'panel/common/controls/Textarea';
import { Button } from 'panel/common/ui/Button';
import { ConfigDialog } from 'panel/common/ui/ConfigDialog';
import theme from 'panel/lib/theme';

import {
    addRule,
    formatRule,
    isProviderRule,
    moveRule,
    parseRule,
    referenced,
    removeEntry,
    replaceEntry,
    RULE_KINDS,
    splitLines,
    validName,
    validRules,
    validProxyAddress,
    validProxyUpstreams,
    type Collection,
    type RoutingConfig,
    type Rule,
} from './routingModel';
import s from './Routing.module.pcss';

type Option = { value: string; label: string };

export const RoutingSelect = (props: {
    label: string;
    value: string;
    choices: Option[];
    onChange: (value: string) => void;
    disabled?: boolean;
}) => {
    const id = createUniqueId();
    const options = () =>
        props.value && !props.choices.some((item) => item.value === props.value)
            ? [...props.choices, { value: props.value, label: props.value }]
            : props.choices;

    return (
        <div class={s.field}>
            <label for={id} class={theme.text.t3}>
                {props.label}
            </label>
            <Select<string>
                id={id}
                inputId={id}
                options={options()}
                value={options().find((item) => item.value === props.value)}
                onChange={(item) => item && props.onChange(item.value)}
                isDisabled={props.disabled}
                size="responsive"
                onCard
            />
        </div>
    );
};

export const namedOptions = (names: string[]): Option[] =>
    names.map((name) => ({ value: name, label: name }));

export const policyOptions = (config: RoutingConfig): Option[] => [
    { value: 'legacy', label: intl.getMessage('dns_routing_legacy') },
    ...namedOptions(Object.keys(config.policies)),
];

const collectionTitle = (collection: Collection) => {
    switch (collection) {
        case 'groups':
            return intl.getMessage('dns_routing_groups');
        case 'policies':
            return intl.getMessage('dns_routing_policies');
        case 'clients':
            return intl.getMessage('dns_routing_clients');
        case 'providers':
            return intl.getMessage('dns_routing_providers');
    }
};

type Props = {
    config: RoutingConfig;
    collection: Collection;
    name?: string;
    onClose: () => void;
    onChange: (config: RoutingConfig) => void;
};

export const RoutingEditor = (props: Props) => {
    // The keyed dialog is remounted for each selected entry; edit a fixed snapshot.
    const existing = untrack(() => props.name);
    const config = untrack(() => props.config);
    const kind = untrack(() => props.collection);
    const group = existing === undefined ? undefined : config.groups[existing];
    const provider = existing === undefined ? undefined : config.providers[existing];
    const firstGroup = Object.keys(config.groups)[0] ?? '';

    const [name, setName] = createSignal(existing ?? '');
    const [groupSource, setGroupSource] = createSignal(group?.source ?? 'custom');
    const [egress, setEgress] = createSignal<string>(group?.proxy
        ? group.proxy.startsWith('socks5') ? 'socks5' : 'http'
        : 'direct');
    const [proxyAddress, setProxyAddress] = createSignal(group?.proxy?.split('://')[1] ?? '');
    const [upstreams, setUpstreams] = createSignal(group?.upstreams?.join('\n') ?? '');
    const [fallbacks, setFallbacks] = createSignal(group?.fallbacks?.join('\n') ?? '');
    const [format, setFormat] = createSignal(provider?.format ?? 'auto');
    const [source, setSource] = createSignal(provider?.path ? 'local' : 'remote');
    const [url, setUrl] = createSignal(provider?.url ?? '');
    const [interval, setInterval] = createSignal(String(provider?.update_interval_hours || 24));
    const [path, setPath] = createSignal(provider?.path ?? '');
    const [category, setCategory] = createSignal(provider?.category ?? '');
    const [behavior, setBehavior] = createSignal(provider?.behavior ?? 'domain');
    const [policy, setPolicy] = createSignal(
        existing === undefined ? 'legacy' : config.clients[existing] ?? 'legacy',
    );
    const [rules, setRules] = createSignal<Rule[]>(
        kind === 'policies' && existing !== undefined
            ? (config.policies[existing] ?? []).map(parseRule)
            : [{ kind: 'MATCH', operand: '', group: firstGroup }],
    );

    const updateRule = (index: number, patch: Partial<Rule>) => {
        setRules((old) => old.map((rule, i) => (i === index ? { ...rule, ...patch } : rule)));
    };

    const validURL = () => {
        try {
            const parsed = new URL(url().trim());
            return ['https:', 'http:'].includes(parsed.protocol) &&
                !!parsed.hostname && !parsed.username && !parsed.password && !parsed.hash;
        } catch {
            return false;
        }
    };

    const valid = () => {
        if (!validName(config, kind, existing ?? name().trim(), existing)) return false;
        switch (kind) {
            case 'groups':
                return groupSource() === 'inherit' || (
                    splitLines(upstreams()).length > 0 &&
                    (egress() === 'direct' || (
                        validProxyAddress(proxyAddress()) &&
                        validProxyUpstreams(upstreams(), true) &&
                        validProxyUpstreams(fallbacks(), false)
                    ))
                );
            case 'policies':
                return validRules(config, rules());
            case 'clients':
                return policy() === 'legacy' || Object.hasOwn(config.policies, policy());
            case 'providers':
                return (
                    (source() === 'local' ? !!path().trim() :
                        validURL() && Number.isInteger(Number(interval())) &&
                        Number(interval()) >= 1 && Number(interval()) <= 720) &&
                    (format() === 'geosite'
                        ? !!category().trim()
                        : ['auto', 'text', 'yaml'].includes(format()) &&
                          ['domain', 'classical'].includes(behavior()))
                );
        }
    };

    const save = () => {
        if (!valid()) return;
        const id = existing ?? name().trim();
        switch (kind) {
            case 'groups':
                props.onChange(
                    replaceEntry(config, kind, id, groupSource() === 'inherit' ? {
                        source: 'inherit',
                    } : {
                        source: 'custom',
                        upstreams: splitLines(upstreams()),
                        fallbacks: splitLines(fallbacks()),
                        ...(egress() === 'direct' ? {} : { proxy: `${egress()}://${proxyAddress().trim()}` }),
                    }, existing),
                );
                break;
            case 'policies':
                props.onChange(replaceEntry(config, kind, id, rules().map(formatRule), existing));
                break;
            case 'clients':
                props.onChange(replaceEntry(config, kind, id, policy(), existing));
                break;
            case 'providers':
                props.onChange(
                    replaceEntry(config, kind, id, {
                        ...(source() === 'local'
                            ? { path: path().trim() }
                            : { url: url().trim(), update_interval_hours: Number(interval()) }),
                        format: format(),
                        ...(format() === 'geosite' || (format() === 'auto' && category().trim())
                            ? { category: category().trim() }
                            : { behavior: behavior() }),
                    }, existing),
                );
                break;
        }
        props.onClose();
    };

    const isReferenced = () => existing !== undefined && referenced(config, kind, existing);
    const remove = () => {
        if (existing === undefined || isReferenced()) return;
        props.onChange(removeEntry(config, kind, existing));
        props.onClose();
    };

    return (
        <ConfigDialog
            scrollBody
            open
            title={collectionTitle(kind)}
            onClose={props.onClose}
            onSubmit={save}
            submitDisabled={!valid()}
            buttonText={intl.getMessage('dns_routing_apply')}
            footer={
                <Show when={existing !== undefined}>
                    <Button variant="secondary" disabled={isReferenced()} onClick={remove}>
                        {intl.getMessage('remove')}
                    </Button>
                </Show>
            }
        >
            <div class={s.fields}>
                <Input
                    id="routing-entry-name"
                    label={kind === 'clients' ? intl.getMessage('dns_routing_selector') : intl.getMessage('dns_routing_name')}
                    placeholder={kind === 'clients' ? '192.168.1.10 / 192.168.1.0/24 / id:phone' : undefined}
                    value={name()}
                    disabled={existing !== undefined}
                    onInput={(e) => setName(e.currentTarget.value)}
                    onCard
                />
                <Show when={name().trim() && !validName(config, kind, name().trim(), existing)}>
                    <p role="alert">{intl.getMessage('dns_routing_name_invalid')}</p>
                </Show>
                <Switch>
                    <Match when={kind === 'groups'}>
                        <RoutingSelect
                            label={intl.getMessage('dns_routing_group_source')}
                            value={groupSource()}
                            choices={[
                                { value: 'custom', label: intl.getMessage('dns_routing_group_custom') },
                                { value: 'inherit', label: intl.getMessage('dns_routing_group_inherit') },
                            ]}
                            onChange={(value) => setGroupSource(value === 'inherit' ? 'inherit' : 'custom')}
                        />
                        <Show when={groupSource() === 'inherit'} fallback={
                            <>
                                <RoutingSelect
                                    label={intl.getMessage('dns_routing_egress')}
                                    value={egress()}
                                    choices={[
                                        { value: 'direct', label: intl.getMessage('dns_routing_egress_direct') },
                                        { value: 'socks5', label: 'SOCKS5' },
                                        { value: 'http', label: 'HTTP CONNECT' },
                                    ]}
                                    onChange={setEgress}
                                />
                                <Show when={egress() !== 'direct'}>
                                    <Input
                                        id="routing-proxy-address"
                                        label={intl.getMessage('dns_routing_proxy_address')}
                                        placeholder="192.168.0.2:7890"
                                        value={proxyAddress()}
                                        onInput={(e) => setProxyAddress(e.currentTarget.value)}
                                        onCard
                                    />
                                    <p class={theme.text.t3}>{intl.getMessage('dns_routing_proxy_hint')}</p>
                                </Show>
                                <Textarea
                                    id="routing-upstreams"
                                    label={intl.getMessage('dns_routing_upstreams')}
                                    placeholder={egress() === 'direct'
                                        ? 'https://dns.google/dns-query\n192.168.1.2:1053'
                                        : 'https://dns.google/dns-query'}
                                    value={upstreams()}
                                    onInput={(e) => setUpstreams(e.currentTarget.value)}
                                    rows={4}
                                    onCard
                                />
                                <Textarea
                                    id="routing-fallbacks"
                                    label={intl.getMessage('dns_routing_fallbacks')}
                                    value={fallbacks()}
                                    onInput={(e) => setFallbacks(e.currentTarget.value)}
                                    rows={3}
                                    onCard
                                />
                            </>
                        }>
                            <p class={theme.text.t3}>{intl.getMessage('dns_routing_inherit_hint')}</p>
                        </Show>
                    </Match>
                    <Match when={kind === 'providers'}>
                        <RoutingSelect
                            label={intl.getMessage('dns_routing_source')}
                            value={source()}
                            choices={[
                                { value: 'remote', label: intl.getMessage('dns_routing_remote') },
                                { value: 'local', label: intl.getMessage('dns_routing_local') },
                            ]}
                            onChange={setSource}
                        />
                        <Show when={source() === 'remote'} fallback={
                            <Input
                                id="routing-provider-path"
                                label={intl.getMessage('dns_routing_path')}
                                placeholder="/opt/adguardhome/work/geosite.dat"
                                value={path()}
                                onInput={(e) => setPath(e.currentTarget.value)}
                                onCard
                            />
                        }>
                            <Input
                                id="routing-provider-url"
                                label={intl.getMessage('dns_routing_url')}
                                placeholder="https://example.com/rules.yaml"
                                value={url()}
                                onInput={(e) => setUrl(e.currentTarget.value)}
                                onCard
                            />
                            <Input
                                id="routing-provider-interval"
                                label={intl.getMessage('dns_routing_interval')}
                                value={interval()}
                                onInput={(e) => setInterval(e.currentTarget.value)}
                                onCard
                            />
                        </Show>
                        <RoutingSelect
                            label={intl.getMessage('dns_routing_format')}
                            value={format()}
                            choices={[{ value: 'auto', label: intl.getMessage('dns_routing_auto') }, ...namedOptions(['geosite', 'yaml', 'text'])]}
                            onChange={setFormat}
                        />
                        <Show when={format() === 'geosite' || format() === 'auto'}>
                            <Input
                                id="routing-provider-category"
                                label={intl.getMessage('dns_routing_category')}
                                placeholder="cn"
                                value={category()}
                                onInput={(e) => setCategory(e.currentTarget.value)}
                                onCard
                            />
                        </Show>
                        <Show when={format() !== 'geosite' && !(format() === 'auto' && category().trim())}>
                            <RoutingSelect
                                label={intl.getMessage('dns_routing_behavior')}
                                value={behavior()}
                                choices={namedOptions(['domain', 'classical'])}
                                onChange={setBehavior}
                            />
                        </Show>
                        <p class={theme.text.t3}>{intl.getMessage('dns_routing_provider_hint')}</p>
                    </Match>
                    <Match when={kind === 'clients'}>
                        <p class={theme.text.t3}>{intl.getMessage('dns_routing_client_hint')}</p>
                        <RoutingSelect
                            label={intl.getMessage('dns_routing_policy_label')}
                            value={policy()}
                            choices={policyOptions(config)}
                            onChange={setPolicy}
                        />
                    </Match>
                    <Match when={kind === 'policies'}>
                        <p class={theme.text.t3}>{intl.getMessage('dns_routing_rule_hint')}</p>
                        <Index each={rules()}>
                            {(rule, index) => (
                                <div class={s.rule}>
                                    <div class={s.ruleHeader}>
                                        <strong>{intl.getMessage('dns_routing_rule')} {index + 1}</strong>
                                        <div class={s.actions}>
                                            <Button compact size="small" variant="secondary" disabled={index === 0}
                                                onClick={() => setRules((old) => moveRule(old, index, -1))}>
                                                {intl.getMessage('dns_routing_up')}
                                            </Button>
                                            <Button compact size="small" variant="secondary"
                                                disabled={index === rules().length - 1}
                                                onClick={() => setRules((old) => moveRule(old, index, 1))}>
                                                {intl.getMessage('dns_routing_down')}
                                            </Button>
                                            <Button compact size="small" variant="secondary"
                                                onClick={() => setRules((old) => old.filter((_, i) => i !== index))}>
                                                {intl.getMessage('remove')}
                                            </Button>
                                        </div>
                                    </div>
                                    <RoutingSelect
                                        label={intl.getMessage('dns_routing_rule_type')}
                                        value={rule().kind}
                                        choices={namedOptions(RULE_KINDS)}
                                        onChange={(value) => updateRule(index, { kind: value, operand: '' })}
                                    />
                                    <Show when={rule().kind !== 'MATCH'}>
                                        <Show when={isProviderRule(rule().kind)} fallback={
                                            <Input
                                                id={`routing-operand-${index}`}
                                                label={intl.getMessage('dns_routing_operand')}
                                                value={rule().operand}
                                                onInput={(e) => updateRule(index, { operand: e.currentTarget.value })}
                                                onCard
                                            />
                                        }>
                                            <RoutingSelect
                                                label={intl.getMessage('dns_routing_provider_label')}
                                                value={rule().operand}
                                                choices={namedOptions(Object.keys(config.providers))}
                                                onChange={(value) => updateRule(index, { operand: value })}
                                            />
                                        </Show>
                                    </Show>
                                    <RoutingSelect
                                        label={intl.getMessage('dns_routing_target')}
                                        value={rule().group}
                                        choices={namedOptions(Object.keys(config.groups))}
                                        onChange={(value) => updateRule(index, { group: value })}
                                    />
                                </div>
                            )}
                        </Index>
                        <Button variant="secondary" onClick={() => setRules((old) => addRule(old, firstGroup))}>
                            {intl.getMessage('dns_routing_add_rule')}
                        </Button>
                        <Show when={!validRules(config, rules())}>
                            <p role="alert">{intl.getMessage('dns_routing_rules_invalid')}</p>
                        </Show>
                    </Match>
                </Switch>
                <Show when={isReferenced()}>
                    <p>{intl.getMessage('dns_routing_in_use')}</p>
                </Show>
            </div>
        </ConfigDialog>
    );
};
