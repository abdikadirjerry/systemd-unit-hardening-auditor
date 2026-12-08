.PHONY: test serve cli

test:
	php tests/test_unit_auditor.php

serve:
	php -S 127.0.0.1:8094 -t public

cli:
	php src/cli.php --sample
