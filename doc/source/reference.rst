Reference
"""""""""

Nonce-Cache
===========

.. wtrl_autodoc_module:: sdv.sec.util.nonce

.. wtrl_autodoc_class:: sdv.sec.util.nonce.NonceStore

``NonceStore.__init__``
~~~~~~~~~~~~~~~~~~~~~~~

.. wtrl_autodoc_method:: sdv.sec.util.nonce.NonceStore.__init__

.. rubric:: Examples

* :ref:`section_reject_a_replay_after_reopening_the_store`

``NonceStore.is_timestamp_valid``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. wtrl_autodoc_method:: sdv.sec.util.nonce.NonceStore.is_timestamp_valid

.. rubric:: Examples

* :ref:`section_reject_a_replay_after_reopening_the_store`

``NonceStore.check_and_store``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. wtrl_autodoc_method:: sdv.sec.util.nonce.NonceStore.check_and_store

.. rubric:: Examples

* :ref:`section_reject_a_replay_after_reopening_the_store`

``NonceStore.close``
~~~~~~~~~~~~~~~~~~~~

.. wtrl_autodoc_method:: sdv.sec.util.nonce.NonceStore.close

.. rubric:: Examples

* :ref:`section_reject_a_replay_after_reopening_the_store`



Secure Filehandling
===================

.. wtrl_autodoc_module:: sdv.sec.util.files

.. wtrl_autodoc_class:: sdv.sec.util.files.DirectoryPolicy

.. rubric:: Examples

* :ref:`section_write_checked`
* :ref:`section_adopt_directory`

.. wtrl_autodoc_class:: sdv.sec.util.files.FilePolicy

.. rubric:: Examples

* :ref:`section_write_checked`

.. wtrl_autodoc_class:: sdv.sec.util.files.CheckedDirectory

``CheckedDirectory.__init__``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. wtrl_autodoc_method:: sdv.sec.util.files.CheckedDirectory.__init__

.. rubric:: Examples

* :ref:`section_adopt_directory`

``CheckedDirectory.close``
~~~~~~~~~~~~~~~~~~~~~~~~~~

.. wtrl_autodoc_method:: sdv.sec.util.files.CheckedDirectory.close

.. rubric:: Examples

* :ref:`section_adopt_directory`
* :ref:`section_write_checked`

``CheckedDirectory.__enter__``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. wtrl_autodoc_method:: sdv.sec.util.files.CheckedDirectory.__enter__

.. rubric:: Examples

* :ref:`section_adopt_directory`
* :ref:`section_write_checked`

``CheckedDirectory.__exit__``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. wtrl_autodoc_method:: sdv.sec.util.files.CheckedDirectory.__exit__

.. rubric:: Examples

* :ref:`section_adopt_directory`
* :ref:`section_write_checked`

``CheckedDirectory.open_directory``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. wtrl_autodoc_method:: sdv.sec.util.files.CheckedDirectory.open_directory

.. rubric:: Examples

* :ref:`section_adopt_directory`

``CheckedDirectory.open_checked``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. wtrl_autodoc_method:: sdv.sec.util.files.CheckedDirectory.open_checked

.. rubric:: Examples

* :ref:`section_read_a_checked_system_file`
* :ref:`section_write_checked`

``files.open_directory_checked``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. wtrl_autodoc_function:: sdv.sec.util.files.open_directory_checked

.. rubric:: Examples

* :ref:`section_write_checked`

``files.open_checked``
~~~~~~~~~~~~~~~~~~~~~~

.. wtrl_autodoc_function:: sdv.sec.util.files.open_checked

.. rubric:: Examples

* :ref:`section_read_a_checked_system_file`

``files.write_atomic``
~~~~~~~~~~~~~~~~~~~~~~

.. wtrl_autodoc_function:: sdv.sec.util.files.write_atomic

.. rubric:: Examples

* :ref:`section_write_checked`

SSH-signatures
==============

.. wtrl_autodoc_module:: sdv.sec.util.sshsig

.. wtrl_autodoc_class:: sdv.sec.util.sshsig.ExecutionPolicy

.. rubric:: Examples

* :ref:`section_sign_and_verify`
* :ref:`section_sign_async`

``sshsig.sign_data``
~~~~~~~~~~~~~~~~~~~~

.. wtrl_autodoc_function:: sdv.sec.util.sshsig.sign_data

.. rubric:: Examples

* :ref:`section_sign_and_verify`

``sshsig.sign_data_async``
~~~~~~~~~~~~~~~~~~~~~~~~~~

.. wtrl_autodoc_function:: sdv.sec.util.sshsig.sign_data_async

.. rubric:: Examples

* :ref:`section_sign_async`

``sshsig.verify_data``
~~~~~~~~~~~~~~~~~~~~~~

.. wtrl_autodoc_function:: sdv.sec.util.sshsig.verify_data

.. rubric:: Examples

* :ref:`section_sign_and_verify`

SSH public keys
===============

.. wtrl_autodoc_module:: sdv.sec.util.sshkeys

.. wtrl_autodoc_class:: sdv.sec.util.sshkeys.PublicKeyInfo

``PublicKeyInfo.fingerprint_sha256_bytes``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. wtrl_autodoc_method:: sdv.sec.util.sshkeys.PublicKeyInfo.fingerprint_sha256_bytes

.. rubric:: Examples

* :ref:`section_inspect_public_key`

``PublicKeyInfo.is_security_key``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. wtrl_autodoc_method:: sdv.sec.util.sshkeys.PublicKeyInfo.is_security_key

.. rubric:: Examples

* :ref:`section_inspect_public_key`
* :ref:`section_classify_security_key`

``sshkeys.parse_public_key``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. wtrl_autodoc_function:: sdv.sec.util.sshkeys.parse_public_key

.. rubric:: Examples

* :ref:`section_inspect_public_key`
* :ref:`section_classify_security_key`

Signed frames
=============

.. wtrl_autodoc_module:: sdv.sec.util.signed_frame

.. wtrl_autodoc_class:: sdv.sec.util.signed_frame.BinaryHeader

.. rubric:: Examples

* :ref:`section_frame_a_signed_message`

``BinaryHeader.version_triple``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. wtrl_autodoc_method:: sdv.sec.util.signed_frame.BinaryHeader.version_triple

.. rubric:: Examples

* :ref:`section_frame_a_signed_message`

``BinaryHeader.for_signing``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. wtrl_autodoc_method:: sdv.sec.util.signed_frame.BinaryHeader.for_signing

.. rubric:: Examples

* :ref:`section_frame_a_signed_message`

``BinaryHeader.to_bytes``
~~~~~~~~~~~~~~~~~~~~~~~~~

.. wtrl_autodoc_method:: sdv.sec.util.signed_frame.BinaryHeader.to_bytes

.. rubric:: Examples

* :ref:`section_frame_a_signed_message`

``BinaryHeader.from_bytes``
~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. wtrl_autodoc_method:: sdv.sec.util.signed_frame.BinaryHeader.from_bytes

.. rubric:: Examples

* :ref:`section_frame_a_signed_message`

``signed_frame.signing_bytes``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. wtrl_autodoc_function:: sdv.sec.util.signed_frame.signing_bytes

.. rubric:: Examples

* :ref:`section_frame_a_signed_message`

``signed_frame.build_frame``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. wtrl_autodoc_function:: sdv.sec.util.signed_frame.build_frame

.. rubric:: Examples

* :ref:`section_frame_a_signed_message`

``signed_frame.parse_frame``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. wtrl_autodoc_function:: sdv.sec.util.signed_frame.parse_frame

.. rubric:: Examples

* :ref:`section_frame_a_signed_message`

``signed_frame.max_frame_size``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. wtrl_autodoc_function:: sdv.sec.util.signed_frame.max_frame_size

.. rubric:: Examples

* :ref:`section_frame_a_signed_message`

.. wtrl_autodoc_class:: sdv.sec.util.signed_frame.FrameFormatError

.. rubric:: Examples

* :ref:`section_frame_a_signed_message`

