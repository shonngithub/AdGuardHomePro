import { fireEvent, render, screen, waitFor } from '@solidjs/testing-library';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { dnsRouting, setDnsRouting, dnsRoutingStatus, refreshDnsRouting } from 'panel/api/generated';
import { Routing } from 'panel/components/DnsSettings/Routing';
import { copyInDom } from 'panel/__tests__/helpers/copy';

vi.mock('panel/api/generated', async (importOriginal) => ({
    ...(await importOriginal<typeof import('panel/api/generated')>()),
    dnsRouting: vi.fn(),
    setDnsRouting: vi.fn(),
    dnsRoutingStatus: vi.fn(),
    refreshDnsRouting: vi.fn(),
}));

const initial = {
    enabled: false,
    default_policy: 'legacy',
    groups: { domestic: { upstreams: ['223.5.5.5'] } },
    policies: {},
    clients: {},
    providers: {},
};

describe('DNS routing settings', () => {
    beforeEach(() => {
        vi.resetAllMocks();
        vi.mocked(dnsRouting).mockResolvedValue(initial);
        vi.mocked(setDnsRouting).mockImplementation(async (config) => config);
    });

    it('keeps edits local until the main save and posts the complete configuration', async () => {
        render(() => <Routing />);
        await screen.findByText('domestic');
        const toggle = document.getElementById('dns-routing-enabled') as HTMLInputElement;
        expect(toggle.checked).toBe(false);
        fireEvent.click(toggle);
        expect(setDnsRouting).not.toHaveBeenCalled();
        fireEvent.click(screen.getByRole('button', { name: copyInDom('save') }));
        await waitFor(() => expect(setDnsRouting).toHaveBeenCalledWith({ ...initial, enabled: true }));
        expect(await screen.findByText(copyInDom('dns_routing_saved'))).toBeInTheDocument();
    });

    it('shows remote subscription metadata and refreshes saved rules', async () => {
        vi.mocked(dnsRouting).mockResolvedValue({
            ...initial,
            providers: { outside: { url: 'https://example.com/rules.yaml', format: 'auto' } },
        });
        vi.mocked(dnsRoutingStatus).mockResolvedValue({
            outside: { count: 1, updated_at: '2026-12-31T12:00:00Z' },
        });
        vi.mocked(refreshDnsRouting).mockResolvedValue({
            outside: { count: 2, updated_at: '2026-12-31T13:00:00Z' },
        });
        render(() => <Routing />);
        expect(await screen.findByRole('heading', { level: 1, name: copyInDom('dns_routing_title') })).toBeInTheDocument();
        expect(await screen.findByText('https://example.com/rules.yaml')).toBeInTheDocument();
        await screen.findByText(`${copyInDom('dns_routing_rule_count')}: 1`);
        fireEvent.click(screen.getByRole('button', { name: copyInDom('dns_routing_refresh') }));
        expect(await screen.findByText(`${copyInDom('dns_routing_rule_count')}: 2`)).toBeInTheDocument();
        expect(refreshDnsRouting).toHaveBeenCalledTimes(1);
        expect(setDnsRouting).not.toHaveBeenCalled();
    });

    it('applies the scroll-constrained dialog shell to the editor', async () => {
        render(() => <Routing />);
        await screen.findByText('domestic');
        fireEvent.click(screen.getByText(copyInDom('dns_routing_add_provider')));
        const submit = await screen.findByTestId('config-dialog-save');
        const scroll = screen.getByTestId('config-dialog-scroll');
        expect(scroll.querySelector('fieldset')).not.toBeNull();
        expect(scroll).not.toContainElement(submit);
        expect(scroll.parentElement).toContainElement(submit);
    });

    it('shows inherited upstreams and edits a proxy address without losing the routing config', async () => {
        const cfg = {
            ...initial,
            groups: {
                domestic: { source: 'inherit' },
                foreign: { source: 'custom', proxy: 'socks5://192.168.0.2:7890',
                    upstreams: ['https://dns.google/dns-query'] },
            },
        };
        vi.mocked(dnsRouting).mockResolvedValue(cfg);
        render(() => <Routing />);
        expect(await screen.findByText(copyInDom('dns_routing_group_inherit'))).toBeInTheDocument();
        fireEvent.click(screen.getByText('foreign'));
        await screen.findByTestId('config-dialog-save');
        const input = document.getElementById('routing-proxy-address') as HTMLInputElement;
        expect(input.value).toBe('192.168.0.2:7890');
        fireEvent.input(input, { target: { value: '192.168.0.3:7890' } });
        fireEvent.click(screen.getByTestId('config-dialog-save'));
        fireEvent.click(screen.getByRole('button', { name: copyInDom('save') }));
        await waitFor(() => expect(setDnsRouting).toHaveBeenCalledWith({
            ...cfg,
            groups: {
                domestic: { source: 'inherit' },
                foreign: {
                    ...cfg.groups.foreign, proxy: 'socks5://192.168.0.3:7890', fallbacks: [],
                },
            },
        }));
    });

    it('imports a complete draft without posting and preserves it on invalid import', async () => {
        render(() => <Routing />);
        await screen.findByText('domestic');
        const input = document.getElementById('routing-import-file') as HTMLInputElement;
        const next = { ...initial, groups: { replacement: { source: 'inherit' } } };
        const selectFile = (content: string) => {
            const file = new File([content], 'routing.json', { type: 'application/json' });
            Object.defineProperty(file, 'text', { value: async () => content });
            fireEvent.change(input, { target: { files: [file] } });
        };
        selectFile(JSON.stringify(next));
        await screen.findByText('replacement');
        expect(setDnsRouting).not.toHaveBeenCalled();
        selectFile('{}');
        await screen.findByText(copyInDom('dns_routing_import_invalid'));
        expect(screen.getByText('replacement')).toBeInTheDocument();
        fireEvent.click(screen.getByRole('button', { name: copyInDom('save') }));
        await waitFor(() => expect(setDnsRouting).toHaveBeenCalledWith(next));
    });

    it('cancels local changes without posting', async () => {
        render(() => <Routing />);
        await screen.findByText('domestic');
        const toggle = document.getElementById('dns-routing-enabled') as HTMLInputElement;
        fireEvent.click(toggle);
        fireEvent.click(screen.getByRole('button', { name: copyInDom('cancel') }));
        expect(toggle.checked).toBe(false);
        expect(setDnsRouting).not.toHaveBeenCalled();
    });
});
