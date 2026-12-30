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
