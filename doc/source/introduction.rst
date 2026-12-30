Introduction
""""""""""""


SDV services and clients share a few security-sensitive operations. A signing
service, for example, needs to verify who sent a request, reject a second use
of the same nonce, and read its configuration from a trusted location.
:wtrl_pkg:`sdv-sec-util` provides these operations so that applications can share their
implementation. We extend the package as concrete needs arise in SDV projects.

An LLM-friendly version of reference and examples is available:
:download:`Download JSON <../../doc-json/sdv-sec-util-with-examples.wtrl.core.rfc-2119.json>`

Installation
============

Install the distribution in your application's Python 3.12 or later environment:

.. code-block:: console

   $ python -m pip install sdv-sec-util

In Python, import from :wtrl_pkg:`sdv.sec.util`. The package uses the Python standard
library. For SSH signatures, the host also needs OpenSSH's :wtrl_cmd:`ssh-keygen`.

Authenticating a request
========================

Use :wtrl_func:`sshsig.verify_data` with the identity and signature namespace your
application expects and an allowed-signers file you control. After successful
verification, pass the authenticated nonce and timestamp to
:wtrl_func:`NonceStore.check_and_store`. Process the request only if this call returns
:wtrl_value:`True`, which means the reservation has been committed. A replay or a
timestamp outside the accepted bounds returns :wtrl_value:`False`. A full store raises
:wtrl_class:`NonceStoreFullError`, and SQLite errors propagate to the caller.

Keep the database in a private, persistent directory on a local filesystem.
Reuse its path across restarts and upgrades. Restoring an older copy loses
the reservations made since that copy was taken.
See :ref:`section_reject_a_replay_after_reopening_the_store`.

Reading and publishing files on Linux
=====================================

Use :wtrl_func:`open_checked` to pass an already checked binary stream to a parser.
For a path with different owners along the way, open a directory with
:wtrl_func:`open_directory_checked`, then use its :wtrl_func:`open_directory` method with the
expected policy for the child. This lets a client open a user's home under a
root-owned parent and continue into that user's private configuration
directory. See :ref:`section_read_a_checked_system_file`.

Use :wtrl_func:`write_atomic` to publish bytes in a checked directory. By default an
existing name raises :wtrl_class:`FileExistsError`. With :wtrl_lit:`replace=True`, publication
replaces the directory entry, including a symbolic link at that name.
:wtrl_class:`FilePublishedError` means the file already became visible before cleanup or
directory synchronization failed. See :ref:`section_write_checked`.

These operations assume trusted owners and privileged processes, a local
filesystem with reliable synchronization, and hard-link support for exclusive
publication. The permission checks examine Unix mode bits. An authorized writer
can still change an open file and must leave temporary publication files alone.

The :doc:`reference` gives the contracts for individual calls. The
:doc:`examples` page includes complete programs you can run locally.
