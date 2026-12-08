<?php

declare(strict_types=1);

namespace SystemdAuditor;

final class SampleUnits
{
    public static function exposedLegacyDaemon(): string
    {
        return <<<'UNIT'
[Unit]
Description=Legacy Payment Webhook Worker
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/webhook-worker --port 9090
Restart=always

[Install]
WantedBy=multi-user.target
UNIT;
    }

    public static function hardenedSandboxedDaemon(): string
    {
        return <<<'UNIT'
[Unit]
Description=Zero-Trust Edge Telemetry Collector
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/edge-collector
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
CapabilityBoundingSet=
SystemCallFilter=@system-service
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
Restart=on-failure

[Install]
WantedBy=multi-user.target
UNIT;
    }
}
