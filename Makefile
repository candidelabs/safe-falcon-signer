# The Python reference of ETHFALCON signs in the tests (script/falcon.py): this installs its environment, in
# lib/ETHFALCON/pythonref/myenv. Another Python can be named with the environment variable FALCON_PYTHON.
install-signer:
	$(MAKE) -C lib/ETHFALCON/pythonref install

test:
	forge test

bench:
	forge test --match-contract GasBenchmarking -vv

bundler-test:
	test/bundler/run.sh

.PHONY: install-signer test bench bundler-test
