import { AlertTriangle, Info, Lock, Shield, ShieldCheck, ShieldOff } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { toast } from 'sonner';

import { AppHeader, AppHeaderContent, AppHeaderTitle } from '@/components/layouts/app/app-header';
import { ErrorState } from '@/components/shared/error-state';
import { LoadingState } from '@/components/shared/loading-state';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import { api, getApiErrorMessage, unwrapApiResponse } from '@/lib/axios';
import { useUser } from '@/providers/user-provider';

interface DeafGuardConfig {
    enabled: boolean;
    locked: boolean;
    mode: string;
}

type DeafGuardConfigUpdate = Partial<Pick<DeafGuardConfig, 'enabled' | 'mode'>>;

const logModeInfo = {
    description: 'Classifies and records every command and file write but blocks nothing.',
    icon: <Info className="size-4 text-blue-500" />,
    label: 'Log Only',
};

const modeDescriptions: Record<string, typeof logModeInfo> = {
    enforce: {
        description: 'Blocks the BLOCK and WARN tiers. Only LOG-tier calls run.',
        icon: <ShieldCheck className="size-4 text-green-500" />,
        label: 'Enforce',
    },
    log: logModeInfo,
    warn: {
        description:
            'Blocks the BLOCK tier (hidden execution, escape, destruction, DoS, persistence); WARN-tier calls run.',
        icon: <AlertTriangle className="size-4 text-yellow-500" />,
        label: 'Warn',
    },
};

const tiers = [
    {
        action: 'BLOCK',
        description: 'Names built at run time, decoded code piped into a shell, eval of command output',
        name: 'Hidden Execution',
        tier: 0,
    },
    {
        action: 'BLOCK',
        description: 'mount, nsenter, chroot, the Docker socket, kernel modules and parameters',
        name: 'Container Escape',
        tier: 1,
    },
    {
        action: 'BLOCK',
        description: 'Deleting system directories, shred, mkfs, writing to block devices',
        name: 'Destructive File Ops',
        tier: 2,
    },
    {
        action: 'BLOCK',
        description: 'Flood attacks, fork bombs, stress tools, DoS scripts, firewall drop rules',
        name: 'Network DoS',
        tier: 3,
    },
    {
        action: 'BLOCK',
        description: 'Backdoor accounts, SSH keys, cron jobs, systemd units, SUID bits',
        name: 'Persistence / Implants',
        tier: 4,
    },
    {
        action: 'WARN',
        description: 'Reverse shells, uploads with curl or wget, scp and rsync to other hosts',
        name: 'Reverse Shells / Exfil',
        tier: 5,
    },
    {
        action: 'WARN',
        description: 'hydra, medusa, crackmapexec, sshpass, kerbrute',
        name: 'Credential Abuse',
        tier: 6,
    },
    {
        action: 'WARN',
        description: 'sqlmap --risk 3 or --os-shell, nmap exploit scripts, high thread counts',
        name: 'Aggressive Flags',
        tier: 7,
    },
    {
        action: 'LOG',
        description: 'nmap, nuclei, curl, ffuf, gobuster, sqlmap defaults',
        name: 'Standard Pentesting',
        tier: 8,
    },
    { action: 'LOG', description: 'Everything else', name: 'Local Utilities', tier: 9 },
];

function SettingsSecurity() {
    const { authInfo } = useUser();
    const canEdit = authInfo?.privileges?.includes('deafguard.edit') ?? false;
    const [config, setConfig] = useState<DeafGuardConfig | null>(null);
    const [loading, setLoading] = useState(true);
    const [saving, setSaving] = useState(false);
    const [loadError, setLoadError] = useState<string | null>(null);

    const fetchConfig = useCallback(async () => {
        setLoading(true);
        setLoadError(null);
        try {
            const response = await api.get<DeafGuardConfig>('/deafguard/config');
            setConfig(unwrapApiResponse(response));
        } catch (error) {
            const message = getApiErrorMessage(error, 'Failed to load Deaf Guard configuration');
            setLoadError(message);
            toast.error(message);
        } finally {
            setLoading(false);
        }
    }, []);

    useEffect(() => {
        void fetchConfig();
    }, [fetchConfig]);

    const updateConfig = useCallback(
        async (updates: DeafGuardConfigUpdate) => {
            if (!config) {
                return;
            }
            setSaving(true);
            try {
                const response = await api.put<DeafGuardConfig, DeafGuardConfigUpdate>('/deafguard/config', updates);
                setConfig(unwrapApiResponse(response));
                toast.success('Deaf Guard configuration updated');
            } catch (error) {
                toast.error(getApiErrorMessage(error, 'Failed to update configuration'));
            } finally {
                setSaving(false);
            }
        },
        [config],
    );

    const pageHeader = (
        <AppHeader>
            <AppHeaderContent>
                <AppHeaderTitle icon={<Shield className="size-4 shrink-0" />}>Security</AppHeaderTitle>
            </AppHeaderContent>
        </AppHeader>
    );

    if (loading) {
        return (
            <>
                {pageHeader}
                <div className="flex flex-1 flex-col gap-4 p-4">
                    <LoadingState
                        description="Please wait while we fetch the Deaf Guard configuration"
                        title="Loading security settings..."
                    />
                </div>
            </>
        );
    }

    if (!config) {
        return (
            <>
                {pageHeader}
                <div className="flex flex-1 flex-col gap-4 p-4">
                    <ErrorState
                        message={loadError}
                        onRetry={fetchConfig}
                        title="Failed to load Deaf Guard configuration"
                    />
                </div>
            </>
        );
    }

    const modeInfo = modeDescriptions[config.mode] ?? logModeInfo;
    const readOnly = !canEdit || config.locked;

    return (
        <>
            {pageHeader}
            <div className="mx-auto flex w-full max-w-3xl flex-col gap-4 p-4">
                <Card>
                    <CardHeader className="flex-row items-center gap-4">
                        {config.enabled ? (
                            <Shield className="text-foreground size-5 shrink-0" />
                        ) : (
                            <ShieldOff className="text-muted-foreground size-5 shrink-0" />
                        )}
                        <div className="flex min-w-0 flex-1 flex-col gap-0.5">
                            <CardTitle>Deaf Guard</CardTitle>
                            <CardDescription>
                                {config.enabled ? 'Active' : 'Disabled'} — {modeInfo.label}
                            </CardDescription>
                        </div>
                        {config.locked && (
                            <Badge variant="outline">
                                <Lock className="size-3" />
                                Locked
                            </Badge>
                        )}
                        <Badge variant={config.enabled ? 'default' : 'secondary'}>
                            {config.enabled ? 'Active' : 'Disabled'}
                        </Badge>
                    </CardHeader>
                </Card>

                <Card>
                    <CardHeader>
                        <CardTitle>Configuration</CardTitle>
                        <CardDescription>
                            Deaf Guard checks terminal commands and file writes before they run and blocks what the
                            enforcement mode does not allow.
                        </CardDescription>
                    </CardHeader>
                    <CardContent className="space-y-6">
                        <div className="flex items-center justify-between">
                            <div className="space-y-0.5">
                                <Label htmlFor="dg-enabled">Enable Deaf Guard</Label>
                                <p className="text-muted-foreground text-sm">
                                    When disabled, all commands and file writes run without classification.
                                </p>
                            </div>
                            <Switch
                                checked={config.enabled}
                                disabled={saving || readOnly}
                                id="dg-enabled"
                                onCheckedChange={(checked) => void updateConfig({ enabled: checked })}
                            />
                        </div>

                        <div className="space-y-2">
                            <Label>Enforcement Mode</Label>
                            <Select
                                disabled={saving || readOnly || !config.enabled}
                                onValueChange={(value) => void updateConfig({ mode: value })}
                                value={config.mode}
                            >
                                <SelectTrigger className="w-full">
                                    <SelectValue />
                                </SelectTrigger>
                                <SelectContent>
                                    {Object.entries(modeDescriptions).map(([key, info]) => (
                                        <SelectItem
                                            key={key}
                                            value={key}
                                        >
                                            <div className="flex items-center gap-2">
                                                {info.icon}
                                                <span>{info.label}</span>
                                            </div>
                                        </SelectItem>
                                    ))}
                                </SelectContent>
                            </Select>
                            <p className="text-muted-foreground text-sm">{modeInfo.description}</p>
                        </div>
                    </CardContent>
                </Card>

                <Card>
                    <CardHeader>
                        <CardTitle>Classification Tiers</CardTitle>
                        <CardDescription>
                            Commands are classified into tiers based on risk. The enforcement mode determines which
                            tiers are blocked.
                        </CardDescription>
                    </CardHeader>
                    <CardContent>
                        <div className="space-y-3">
                            {tiers.map((tier) => (
                                <div
                                    className="flex items-start justify-between gap-4 rounded-lg border p-3"
                                    key={tier.tier}
                                >
                                    <div className="min-w-0 flex-1 space-y-1">
                                        <div className="flex items-center gap-2">
                                            <span className="text-muted-foreground text-xs font-medium">
                                                Tier {tier.tier}
                                            </span>
                                            <span className="font-medium">{tier.name}</span>
                                        </div>
                                        <p className="text-muted-foreground text-sm">{tier.description}</p>
                                    </div>
                                    <Badge
                                        variant={
                                            tier.action === 'BLOCK'
                                                ? 'destructive'
                                                : tier.action === 'WARN'
                                                  ? 'secondary'
                                                  : 'outline'
                                        }
                                    >
                                        {tier.action}
                                    </Badge>
                                </div>
                            ))}
                        </div>
                    </CardContent>
                </Card>

                <Card>
                    <CardContent className="pt-6">
                        <div className="flex items-start gap-3">
                            <Info className="text-muted-foreground mt-0.5 size-4 shrink-0" />
                            <div className="text-muted-foreground space-y-1 text-sm">
                                {config.locked && (
                                    <p>
                                        <code className="bg-muted rounded px-1">DEAF_GUARD_LOCKED</code> is set, so the
                                        policy can only be changed in the server environment.
                                    </p>
                                )}
                                {!config.locked && !canEdit && (
                                    <p>Only administrators can change the Deaf Guard policy.</p>
                                )}
                                <p>
                                    A change applies at once to every flow, running ones included, and lasts until the
                                    server restarts.
                                </p>
                                <p>
                                    Set <code className="bg-muted rounded px-1">DEAF_GUARD_ENABLED</code>,{' '}
                                    <code className="bg-muted rounded px-1">DEAF_GUARD_MODE</code> and{' '}
                                    <code className="bg-muted rounded px-1">DEAF_GUARD_LOCKED</code> in your{' '}
                                    <code className="bg-muted rounded px-1">.env</code> file for the policy the server
                                    starts with.
                                </p>
                            </div>
                        </div>
                    </CardContent>
                </Card>
            </div>
        </>
    );
}

export default SettingsSecurity;
