import { fireEvent, render, screen, waitFor } from '@solidjs/testing-library';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { dnsRouting, setDnsRouting } from 'panel/api/generated';
import { Routing } from 'panel/components/DnsSettings/Routing';
import { copyInDom } from 'panel/__tests__/helpers/copy';

vi.mock('panel/api/generated', async (importOriginal) => ({
    ...(await importOriginal<typeof import('panel/api/generated')>()),
    dnsRouting: vi.fn(),
    setDnsRouting: vi.fn(),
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
