# UnitShield — Stateless `systemd` Service Security Sandbox Auditor (`php-systemd-unit-hardening-auditor`)

A **stateless, database-free PHP 8.3+ developer tool** for auditing Linux `systemd` `.service` units against kernel sandboxing best practices (`DynamicUser`, `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `CapabilityBoundingSet`, and `SystemCallFilter`) and generating drop-in `override.conf` remediations.

## Running Locally
```bash
php tests/test_unit_auditor.php
php -S 127.0.0.1:8094 -t public
```
