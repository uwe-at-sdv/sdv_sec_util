#!/bin/bash

# doc-json/examples.json has been created by Code.

waterlint render-json --basedir src --obj sdv.sec.util.nonce sdv.sec.util.files sdv.sec.util.sshsig sdv.sec.util.sshkeys sdv.sec.util.signed_frame --out-dir doc-json --out-prefix sdv-sec-util --no-allow-local-paths --no-include-imported
waterlint add-example-json --examples doc-json/examples.json --basedir . --out doc-json/sdv-sec-util-with-examples.wtrl.core.rfc-2119.json --in doc-json/sdv-sec-util.wtrl.core.rfc-2119.json
