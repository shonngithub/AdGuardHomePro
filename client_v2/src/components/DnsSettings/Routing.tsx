import { createSignal, onMount, Show } from 'solid-js';
import cn from 'clsx';

import { dnsRouting, setDnsRouting } from 'panel/api/generated';
import intl from 'panel/common/intl';
import { Button } from 'panel/common/ui/Button';
import theme from 'panel/lib/theme';

import s from './Routing.module.pcss';

export const Routing = () => {
    const [value, setValue] = createSignal('');
    const [savedValue, setSavedValue] = createSignal('');
    const [busy, setBusy] = createSignal(true);
    const [error, setError] = createSignal('');
    const [saved, setSaved] = createSignal(false);

    const update = (config: Record<string, unknown>) => {
        const formatted = JSON.stringify(config, null, 2);
        setValue(formatted);
        setSavedValue(formatted);
    };

    onMount(async () => {
        try {
            update(await dnsRouting());
        } catch (e) {
            setError(String(e));
        } finally {
            setBusy(false);
        }
    });

    const save = async () => {
        setBusy(true);
        setError('');
        setSaved(false);
        try {
            const config = JSON.parse(value()) as Record<string, unknown>;
            if (!config || typeof config !== 'object' || Array.isArray(config)) {
                throw new Error(intl.getMessage('dns_routing_invalid'));
            }
            update(await setDnsRouting(config));
            setSaved(true);
        } catch (e) {
            setError(String(e));
        } finally {
            setBusy(false);
        }
    };

    return (
        <section class={s.section}>
            <h2 class={cn(theme.layout.subtitle, theme.title.h5, theme.title.h4_tablet)}>
                {intl.getMessage('dns_routing_title')}
            </h2>
            <p>{intl.getMessage('dns_routing_desc')}</p>
            <label for="dns-routing-json">{intl.getMessage('dns_routing_json')}</label>
            <textarea
                id="dns-routing-json"
                class={s.editor}
                rows={14}
                spellcheck={false}
                value={value()}
                disabled={busy() || !savedValue()}
                onInput={(e) => {
                    setValue(e.currentTarget.value);
                    setSaved(false);
                }}
            />
            <div class={s.actions}>
                <Button disabled={busy() || !savedValue() || value() === savedValue()} onClick={save}>
                    {intl.getMessage('save')}
                </Button>
                <Button
                    variant="secondary"
                    disabled={busy() || value() === savedValue()}
                    onClick={() => {
                        setValue(savedValue());
                        setError('');
                        setSaved(false);
                    }}
                >
                    {intl.getMessage('cancel')}
                </Button>
            </div>
            <Show when={error()}>
                <p role="alert">{error()}</p>
            </Show>
            <Show when={saved()}>
                <p role="status">{intl.getMessage('dns_routing_saved')}</p>
            </Show>
        </section>
    );
};
