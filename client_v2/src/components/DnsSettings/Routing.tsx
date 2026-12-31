import { createMemo, createSignal, For, onMount, Show } from 'solid-js';
import cn from 'clsx';

import { dnsRouting, setDnsRouting } from 'panel/api/generated';
import intl from 'panel/common/intl';
import { Button } from 'panel/common/ui/Button';
import { SettingRow } from 'panel/common/ui/SettingRow';
import theme from 'panel/lib/theme';

import { RoutingEditor, RoutingSelect, policyOptions } from './RoutingEditor';
import { normalizeRouting, type Collection, type RoutingConfig } from './routingModel';
import s from './Routing.module.pcss';

type Selection = { collection: Collection; name?: string };

export const Routing = () => {
    const [config, setConfig] = createSignal<RoutingConfig>();
    const [original, setOriginal] = createSignal<RoutingConfig>();
    const [selection, setSelection] = createSignal<Selection>();
    const [busy, setBusy] = createSignal(true);
    const [error, setError] = createSignal('');
    const [saved, setSaved] = createSignal(false);
    const dirty = createMemo(() => JSON.stringify(config()) !== JSON.stringify(original()));

    const load = async () => {
        setBusy(true);
        setError('');
        try {
            const next = normalizeRouting(await dnsRouting());
            setConfig(next);
            setOriginal(next);
        } catch (e) {
            setError(String(e));
        } finally {
            setBusy(false);
        }
    };

    onMount(load);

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
        <section class={s.section}>
            <h2 class={cn(theme.layout.subtitle, theme.title.h5, theme.title.h4_tablet)}>
                {intl.getMessage('dns_routing_title')}
            </h2>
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
                            disabled={busy()}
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
                                        value={current().groups[name]?.upstreams?.join(', ')}
                                        disabled={busy()}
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
                                disabled={busy() || groupNames().length >= 32}
                                onClick={() => open('groups')}
                            />
                        </div>
                        <div class={s.list}>
                            <h3 class={theme.title.h5}>{intl.getMessage('dns_routing_providers')}</h3>
                            <For each={providerNames()}>
                                {(name, index) => (
                                    <SettingRow
                                        variant="link"
                                        id={`routing-provider-${index()}`}
                                        title={name}
                                        value={current().providers[name]?.path}
                                        description={current().providers[name]?.format}
                                        disabled={busy()}
                                        onClick={() => open('providers', name)}
                                    />
                                )}
                            </For>
                            <SettingRow
                                variant="link"
                                id="routing-add-provider"
                                title={intl.getMessage('dns_routing_add_provider')}
                                titleLink
                                hideArrow
                                disabled={busy()}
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
                                        disabled={busy()}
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
                                disabled={busy() || !groupNames().length}
                                onClick={() => open('policies')}
                            />
                            <Show when={!groupNames().length}>
                                <p class={theme.text.t3}>{intl.getMessage('dns_routing_group_first')}</p>
                            </Show>
                            <RoutingSelect
                                label={intl.getMessage('dns_routing_default')}
                                value={current().default_policy}
                                choices={policyOptions(current())}
                                disabled={busy()}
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
                                            item.value === current().clients[name])?.label ?? current().clients[name]}
                                        disabled={busy()}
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
                                disabled={busy()}
                                onClick={() => open('clients')}
                            />
                        </div>
                        <div class={theme.form.actionRow}>
                            <Button disabled={busy() || !dirty()} onClick={save}>
                                {intl.getMessage('save')}
                            </Button>
                            <Button
                                variant="secondary"
                                disabled={busy() || !dirty()}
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
    );
};
