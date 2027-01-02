Examples
""""""""

.. _section_reject_a_replay_after_reopening_the_store:

Reject a replay after reopening the store
=========================================

Run ``python replay.py`` to submit the same nonce and timestamp twice.
The timestamp passes the preliminary clock check. The first reservation returns
``True`` and the second returns ``False`` because the
reservation survives closing and reopening the database. The example uses a
temporary directory so each run starts fresh. A service keeps its database
between runs and reserves a nonce only after authenticating the request.

.. literalinclude:: examples/replay.py
   :language: python

.. _section_read_a_checked_system_file:

Read a checked system file
==========================

On Linux, run ``python read_checked.py`` to count entries in ``/etc/passwd``.
The default policy requires the file and its parent directories to belong to
UID and GID zero, with group and other write permissions clear. The loop
reads from the same descriptor that passed the checks.

.. literalinclude:: examples/read_checked.py
   :language: python

.. _section_write_checked:

Publish and read a private file
===============================

Run ``python write_checked.py`` on Linux. The program opens a child relative
to a trusted workspace descriptor, publishes a file with mode 0600 and reads
the port number back using a policy that disallows group and other read access.

.. literalinclude:: examples/write_checked.py
   :language: python

.. _section_adopt_directory:

Transfer ownership of a directory descriptor
============================================

Run ``python adopt_directory.py`` on Linux. The constructor takes ownership
of a descriptor for a directory the caller already trusts. The child has its
own descriptor, so its context can outlive an explicit close of the parent.

.. literalinclude:: examples/adopt_directory.py
   :language: python

.. _section_sign_and_verify:

Sign a message and detect a change
==================================

From the examples directory, create a disposable key and an allowed-signers
file for the expected identity, Alice. Use an empty passphrase for this
unattended example.

.. code-block:: shell

   work=$(mktemp -d)
   ssh-keygen -q -t ed25519 -N '' -f "$work/key"
   printf 'alice namespaces="example@sdv" %s\n' "$(cat "$work/key.pub")" > "$work/allowed_signers"
   python sign_and_verify.py "$work/key" "$work/allowed_signers"

The program signs the original bytes once. Verification prints
``port=8443 True`` for the original message and ``port=8080 False`` for the
changed message, using the same signature, identity, registry and namespace.

.. literalinclude:: examples/sign_and_verify.py
   :language: python

.. _section_sign_async:

Sign a file from an asynchronous client
=======================================

In the same shell, create a second key and enter a test passphrase when
prompted. Run the client from a foreground terminal. OpenSSH reads the
passphrase there while the client writes the detached signature to stdout.
The terminal-only policy disables SSH agent and Askpass access.

.. code-block:: shell

   ssh-keygen -q -t ed25519 -f "$work/client"
   printf 'port=8443\n' > "$work/message"
   python sign_async.py "$work/client" "$work/message" > "$work/message.sig"
   printf 'alice %s\n' "$(cat "$work/client.pub")" > "$work/client_signers"
   ssh-keygen -Y verify -f "$work/client_signers" -I alice -n example@sdv -s "$work/message.sig" < "$work/message"

.. literalinclude:: examples/sign_async.py
   :language: python

.. _section_inspect_public_key:

Inspect a public key
====================

This example creates a temporary software Ed25519 key with OpenSSH, then
prints the parsed metadata and raw fingerprint prefix. The private key remains
inside the temporary directory and is removed when the program exits.

.. literalinclude:: examples/inspect_public_key.py
   :language: python

.. _section_classify_security_key:

Classify the OpenSSH security-key format
========================================

This example builds a structurally valid synthetic ``sk-ssh-ed25519`` record
and shows that the parser recognizes the OpenSSH security-key type. It does
not represent a key enrolled on a physical authenticator and cannot be used
for signing.

.. literalinclude:: examples/classify_security_key.py
   :language: python

.. _section_frame_a_signed_message:

Build and parse a signed frame
==============================

Run ``python signed_frame.py`` from the examples directory. It constructs the
signature input, builds a complete frame after a stand-in signature is
available, parses its header and contents, and rejects a frame with trailing
bytes. The ``demo-signature`` value is only placeholder data: this example
demonstrates framing, not cryptographic signing or signature verification.

.. literalinclude:: examples/signed_frame.py
   :language: python
