import { createMemo, createSignal, For, onCleanup, onMount, Show, untrack } from 'solid-js';
import cn from 'clsx';

import { dnsRouting, setDnsRouting, dnsRoutingStatus, refreshDnsRouting } from 'panel/api/generated';
import intl from 'panel/common/intl';
import { Button } from 'panel/common/ui/Button';
import { SettingRow } from 'panel/common/ui/SettingRow';
import theme from 'panel/lib/theme';

import { RoutingEditor, RoutingSelect, policyOptions } from './RoutingEditor';
import { normalizeRouting, type Collection, type RoutingConfig, type ProviderStatus } from './routingModel';
import s from './Routing.module.pcss';

type Selection = { collection: Collection; name?: string };

export const Routing = () => {
    const [config, setConfig] = createSignal<RoutingConfig>();
    const [original, setOriginal] = createSignal<RoutingConfig>();
    const [selection, setSelection] = createSignal<Selection>();
    const [busy, setBusy] = createSignal(true);
    const [error, setError] = createSignal('');
    const [saved, setSaved] = createSignal(false);
    const [statuses, setStatuses] = createSignal<Record<string, ProviderStatus>>({});
    const [refreshing, setRefreshing] = createSignal(false);
    const dirty = createMemo(() => JSON.stringify(config()) !== JSON.stringify(original()));

    const hasRemote = () => Object.values(original()?.providers ?? {}).some((p) => !!p.url);
    const loadStatus = async () => {
        if (!hasRemote()) {
            setStatuses({});
            return;
        }
        try {
            setStatuses(await dnsRoutingStatus() as Record<string, ProviderStatus>);
        } catch {
            // Configuration is still editable when status polling fails.
        }
    };
    const refresh = async () => {
        setRefreshing(true);
        setError('');
        try {
            setStatuses(await refreshDnsRouting() as Record<string, ProviderStatus>);
        } catch (e) {
            setError(String(e));
            await loadStatus();
        } finally {
            setRefreshing(false);
        }
    };

    const load = async () => {
        setBusy(true);
        setError('');
        try {
            const next = normalizeRouting(await dnsRouting());
            setConfig(next);
            setOriginal(next);
            await loadStatus();
        } catch (e) {
            setError(String(e));
        } finally {
            setBusy(false);
        }
    };

    onMount(() => {
        void load();
        const timer = window.setInterval(() => {
            untrack(() => {
                if (!refreshing() && !busy()) void loadStatus();
            });
        }, 30000);
        onCleanup(() => window.clearInterval(timer));
    });

    const update = (next: RoutingConfig) => {
        setConfig(next);
        setSaved(false);
        setError('');
    };

    const save = async () => {
        const next = config();
        if (!next || !dirty() || busy()) return;
        setBusy(true);
        setError('');
        setSaved(false);
        try {
            const response = normalizeRouting(await setDnsRouting(next));
            setConfig(response);
            setOriginal(response);
            await loadStatus();
            setSaved(true);
        } catch (e) {
            setError(String(e));
        } finally {
            setBusy(false);
        }
    };

    const open = (collection: Collection, name?: string) => setSelection({ collection, name });
    const groupNames = () => Object.keys(config()?.groups ?? {});
    const policyNames = () => Object.keys(config()?.policies ?? {});
    const providerNames = () => Object.keys(config()?.providers ?? {});
    const clientNames = () => Object.keys(config()?.clients ?? {});

    return (
        <div class={theme.layout.container}>
            <div class={cn(theme.layout.containerIn, theme.layout.containerIn_one_col)}>
                <h1 class={cn(theme.layout.title, theme.title.h4, theme.title.h3_tablet)}>
                    {intl.getMessage('dns_routing_title')}
                </h1>
                <section class={s.section}>
                    <Show when={config()} fallback={
                        <Show when={!busy()}>
                            <Button variant="secondary" onClick={load}>
                                {intl.getMessage('dns_routing_retry')}
                            </Button>
                        </Show>
                    }>
                        {(current) => (
                            <>
                                <SettingRow
                                    variant="switch"
                                    id="dns-routing-enabled"
                                    title={intl.getMessage('dns_routing_enabled')}
                                    description={intl.getMessage('dns_routing_desc')}
                                    checked={current().enabled}
                                    disabled={busy() || refreshing()}
                                    onChange={(enabled) => update({ ...current(), enabled })}
                                />
                                <div class={s.list}>
                                    <h3 class={theme.title.h5}>{intl.getMessage('dns_routing_groups')}</h3>
                                    <For each={groupNames()}>
                                        {(name, index) => (
                                            <SettingRow
                                                variant="link"
                                                id={`routing-group-${index()}`}
                                                title={name}
                                                value={current().groups[name]?.source === 'inherit'
                                                    ? intl.getMessage('dns_routing_group_inherit')
                                                    : current().groups[name]?.upstreams?.join(', ')}
                                                description={current().groups[name]?.proxy ||
                                                    intl.getMessage('dns_routing_egress_direct')}
                                                disabled={busy() || refreshing()}
                                                onClick={() => open('groups', name)}
                                            />
                                        )}
                                    </For>
                                    <SettingRow
                                        variant="link"
                                        id="routing-add-group"
                                        title={intl.getMessage('dns_routing_add_group')}
                                        titleLink
                                        hideArrow
                                        disabled={busy() || refreshing() || groupNames().length >= 32}
                                        onClick={() => open('groups')}
                                    />
                                </div>
                                <div class={s.list}>
                                    <div class={s.ruleHeader}>
                                        <h3 class={theme.title.h5}>{intl.getMessage('dns_routing_providers')}</h3>
                                        <Show when={hasRemote()}>
                                            <Button size="small" variant="secondary"
                                                disabled={busy() || refreshing() || dirty()} onClick={refresh}>
                                                {intl.getMessage(refreshing()
                                                    ? 'dns_routing_refreshing' : 'dns_routing_refresh')}
                                            </Button>
                                        </Show>
                                    </div>
                                    <For each={providerNames()}>
                                        {(name, index) => (
                                            <div class={s.provider}>
                                                <SettingRow
                                                    variant="link"
                                                    id={`routing-provider-${index()}`}
                                                    title={name}
                                                    value={current().providers[name]?.url ??
                                                        current().providers[name]?.path}
                                                    description={current().providers[name]?.format}
                                                    disabled={busy() || refreshing()}
                                                    onClick={() => open('providers', name)}
                                                />
                                                <Show when={current().providers[name]?.url && !dirty()}>
                                                    <div class={s.status}>
                                                        <Show when={statuses()[name]?.count} fallback={
                                                            <span>{intl.getMessage('dns_routing_pending')}</span>
                                                        }>
                                                            <span>
                                                                {intl.getMessage('dns_routing_rule_count')}: {statuses()[name].count}
                                                            </span>
                                                            <span>
                                                                {intl.getMessage('dns_routing_updated')}: {' '}
                                                                {new Date(statuses()[name].updated_at).toLocaleString()}
                                                            </span>
                                                        </Show>
                                                        <Show when={statuses()[name]?.error}>
                                                            <p role="status">
                                                                {intl.getMessage('dns_routing_refresh_error')}: {' '}
                                                                {statuses()[name].error}
                                                            </p>
                                                        </Show>
                                                    </div>
                                                </Show>
                                            </div>
                                        )}
                                    </For>
                                    <SettingRow
                                        variant="link"
                                        id="routing-add-provider"
                                        title={intl.getMessage('dns_routing_add_provider')}
                                        titleLink
                                        hideArrow
                                        disabled={busy() || refreshing()}
                                        onClick={() => open('providers')}
                                    />
                                </div>
                                <div class={s.list}>
                                    <h3 class={theme.title.h5}>{intl.getMessage('dns_routing_policies')}</h3>
                                    <For each={policyNames()}>
                                        {(name, index) => (
                                            <SettingRow
                                                variant="link"
                                                id={`routing-policy-${index()}`}
                                                title={name}
                                                value={current().policies[name]?.join(' · ')}
                                                disabled={busy() || refreshing()}
                                                onClick={() => open('policies', name)}
                                            />
                                        )}
                                    </For>
                                    <SettingRow
                                        variant="link"
                                        id="routing-add-policy"
                                        title={intl.getMessage('dns_routing_add_policy')}
                                        titleLink
                                        hideArrow
                                        disabled={busy() || refreshing() || !groupNames().length}
                                        onClick={() => open('policies')}
                                    />
                                    <Show when={!groupNames().length}>
                                        <p class={theme.text.t3}>{intl.getMessage('dns_routing_group_first')}</p>
                                    </Show>
                                    <RoutingSelect
                                        label={intl.getMessage('dns_routing_default')}
                                        value={current().default_policy}
                                        choices={policyOptions(current())}
                                        disabled={busy() || refreshing()}
                                        onChange={(default_policy) => update({ ...current(), default_policy })}
                                    />
                                </div>
                                <div class={s.list}>
                                    <h3 class={theme.title.h5}>{intl.getMessage('dns_routing_clients')}</h3>
                                    <For each={clientNames()}>
                                        {(name, index) => (
                                            <SettingRow
                                                variant="link"
                                                id={`routing-client-${index()}`}
                                                title={name}
                                                value={policyOptions(current()).find((item) =>
                                                    item.value === current().clients[name])?.label ??
                                                    current().clients[name]}
                                                disabled={busy() || refreshing()}
                                                onClick={() => open('clients', name)}
                                            />
                                        )}
                                    </For>
                                    <SettingRow
                                        variant="link"
                                        id="routing-add-client"
                                        title={intl.getMessage('dns_routing_add_client')}
                                        titleLink
                                        hideArrow
                                        disabled={busy() || refreshing()}
                                        onClick={() => open('clients')}
                                    />
                                </div>
                                <div class={cn(theme.form.actionRow, s.actions)}>
                                    <Button disabled={busy() || refreshing() || !dirty()} onClick={save}>
                                        {intl.getMessage('save')}
                                    </Button>
                                    <Button
                                        variant="secondary"
                                        disabled={busy() || refreshing() || !dirty()}
                                        onClick={() => {
                                            const previous = original();
                                            if (previous) update(previous);
                                        }}
                                    >
                                        {intl.getMessage('cancel')}
                                    </Button>
                                </div>
                                <Show when={dirty()}>
                                    <p role="status">{intl.getMessage('dns_routing_unsaved')}</p>
                                </Show>
                                <Show when={selection()} keyed>
                                    {(edit) => (
                                        <RoutingEditor
                                            config={current()}
                                            collection={edit.collection}
                                            name={edit.name}
                                            onClose={() => setSelection(undefined)}
                                            onChange={update}
                                        />
                                    )}
                                </Show>
                            </>
                        )}
                    </Show>
                    <Show when={error()}><p role="alert">{error()}</p></Show>
                    <Show when={saved()}><p role="status">{intl.getMessage('dns_routing_saved')}</p></Show>
                </section>
            </div>
        </div>
    );
};
