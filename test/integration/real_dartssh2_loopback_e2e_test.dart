import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;
import 'package:sftp_cloud_drive/core/errors/app_errors.dart';
import 'package:sftp_cloud_drive/core/models/endpoint_address.dart';
import 'package:sftp_cloud_drive/features/auth_keys/domain/ed25519_key_service.dart';
import 'package:sftp_cloud_drive/features/connection/data/dartssh2_sftp_connector.dart';
import 'package:sftp_cloud_drive/features/connection/domain/sftp_transport.dart';

/// Embedded real TCP loopback SSH2 + SFTP test server powered by `paramiko`.
///
/// `dartssh2` 4.5.0 is a client-only library and does not ship an `SSHServer`
/// class, so this integration test exercises [Dartssh2SftpConnector] against an
/// independent RFC 4253 / 4252 / 4254 SSH2+SFTP server implementation over a
/// real `127.0.0.1:<ephemeral>` TCP socket.
const String _paramikoServerScript = r'''
import base64
import errno
import io
import json
import os
import socket
import stat
import sys
import threading

import paramiko


def _os_errno_to_sftp(err):
    return paramiko.SFTPServer.convert_errno(err)


class _ScopedSftpHandle(paramiko.SFTPHandle):
    def __init__(self, fobj, flags):
        super().__init__(flags)
        self._fobj = fobj

    def read(self, offset, length):
        try:
            self._fobj.seek(offset)
            return self._fobj.read(length)
        except OSError as e:
            return _os_errno_to_sftp(e.errno)

    def write(self, offset, data):
        try:
            self._fobj.seek(offset)
            self._fobj.write(data)
            self._fobj.flush()
            return paramiko.SFTP_OK
        except OSError as e:
            return _os_errno_to_sftp(e.errno)

    def stat(self):
        try:
            return paramiko.SFTPAttributes.from_stat(os.fstat(self._fobj.fileno()))
        except OSError as e:
            return _os_errno_to_sftp(e.errno)

    def close(self):
        try:
            self._fobj.close()
        finally:
            super().close()


class _ScopedSftpServer(paramiko.SFTPServerInterface):
    def __init__(self, server, root_dir):
        super().__init__(server)
        self._root = os.path.realpath(root_dir)

    def _resolve(self, path):
        rel = path.lstrip("/")
        joined = os.path.realpath(os.path.join(self._root, rel))
        if joined != self._root and not joined.startswith(self._root + os.sep):
            return None
        return joined

    def list_folder(self, path):
        target = self._resolve(path)
        if target is None:
            return paramiko.SFTP_PERMISSION_DENIED
        try:
            out = []
            for name in os.listdir(target):
                st = os.lstat(os.path.join(target, name))
                attr = paramiko.SFTPAttributes.from_stat(st)
                attr.filename = name
                out.append(attr)
            return out
        except OSError as e:
            return _os_errno_to_sftp(e.errno)

    def stat(self, path):
        target = self._resolve(path)
        if target is None:
            return paramiko.SFTP_PERMISSION_DENIED
        try:
            return paramiko.SFTPAttributes.from_stat(os.stat(target))
        except OSError as e:
            return _os_errno_to_sftp(e.errno)

    def lstat(self, path):
        target = self._resolve(path)
        if target is None:
            return paramiko.SFTP_PERMISSION_DENIED
        try:
            return paramiko.SFTPAttributes.from_stat(os.lstat(target))
        except OSError as e:
            return _os_errno_to_sftp(e.errno)

    def open(self, path, flags, attr):
        target = self._resolve(path)
        if target is None:
            return paramiko.SFTP_PERMISSION_DENIED
        try:
            if (flags & os.O_CREAT) and (flags & os.O_TRUNC):
                mode = "w+b"
            elif flags & os.O_CREAT:
                mode = "a+b" if (flags & os.O_APPEND) else "r+b"
                if not os.path.exists(target):
                    mode = "w+b"
            elif flags & (os.O_WRONLY | os.O_RDWR):
                mode = "r+b"
            else:
                mode = "rb"
            fobj = open(target, mode)
            return _ScopedSftpHandle(fobj, flags)
        except OSError as e:
            return _os_errno_to_sftp(e.errno)

    def mkdir(self, path, attr):
        target = self._resolve(path)
        if target is None:
            return paramiko.SFTP_PERMISSION_DENIED
        try:
            os.mkdir(target)
            return paramiko.SFTP_OK
        except OSError as e:
            return _os_errno_to_sftp(e.errno)

    def rename(self, oldpath, newpath):
        src = self._resolve(oldpath)
        dst = self._resolve(newpath)
        if src is None or dst is None:
            return paramiko.SFTP_PERMISSION_DENIED
        try:
            os.replace(src, dst)
            return paramiko.SFTP_OK
        except OSError as e:
            return _os_errno_to_sftp(e.errno)

    def remove(self, path):
        target = self._resolve(path)
        if target is None:
            return paramiko.SFTP_PERMISSION_DENIED
        try:
            os.remove(target)
            return paramiko.SFTP_OK
        except OSError as e:
            return _os_errno_to_sftp(e.errno)

    def rmdir(self, path):
        target = self._resolve(path)
        if target is None:
            return paramiko.SFTP_PERMISSION_DENIED
        try:
            os.rmdir(target)
            return paramiko.SFTP_OK
        except OSError as e:
            return _os_errno_to_sftp(e.errno)


class _StrictServerInterface(paramiko.ServerInterface):
    def __init__(self, expected_user, expected_pubkey_blob, events):
        self._expected_user = expected_user
        self._expected_blob = expected_pubkey_blob
        self._events = events
        self.sftp_ready = threading.Event()

    def get_allowed_auths(self, username):
        return "publickey"

    def check_auth_password(self, username, password):
        self._events.append({"event": "password_attempt", "user": username})
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        key_blob = key.asbytes()
        matched = (
            username == self._expected_user
            and key.get_name() == "ssh-ed25519"
            and key_blob == self._expected_blob
        )
        self._events.append({
            "event": "publickey_auth",
            "user": username,
            "key_type": key.get_name(),
            "matched": matched,
        })
        return paramiko.AUTH_SUCCESSFUL if matched else paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED


def _load_host_key(cfg):
    mode = cfg["host_key_mode"]
    if mode == "rsa":
        return paramiko.RSAKey.generate(2048)
    with open(cfg["host_key_pem_path"], "r", encoding="utf-8") as fh:
        return paramiko.Ed25519Key.from_private_key(fh)


def _serve_client(conn, host_key, cfg, events):
    transport = None
    try:
        transport = paramiko.Transport(conn)
        transport.local_version = cfg.get("banner", "SSH-2.0-ParamikoLoopbackTest")
        transport.add_server_key(host_key)
        if cfg["host_key_mode"] == "rsa":
            sec_opts = transport.get_security_options()
            sec_opts.key_types = ("rsa-sha2-256", "rsa-sha2-512", "ssh-rsa")
        transport.set_subsystem_handler(
            "sftp",
            paramiko.SFTPServer,
            sftp_si=_ScopedSftpServer,
            root_dir=cfg["sftp_root"],
        )
        expected_blob = base64.b64decode(cfg["expected_client_pubkey_blob_b64"])
        iface = _StrictServerInterface(cfg["username"], expected_blob, events)
        transport.start_server(server=iface)
        chan = transport.accept(10)
        if chan is not None:
            while transport.is_active():
                transport.join(0.2)
    except Exception as exc:
        events.append({"event": "server_error", "error": repr(exc)})
    finally:
        if transport is not None:
            try:
                transport.close()
            except Exception:
                pass
        try:
            conn.close()
        except Exception:
            pass


def main():
    cfg_path = sys.argv[1]
    with open(cfg_path, "r", encoding="utf-8") as fh:
        cfg = json.load(fh)
    events = []
    host_key = _load_host_key(cfg)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port = srv.getsockname()[1]
    print(json.dumps({"port": port, "host_key_type": host_key.get_name()}), flush=True)

    stop_event = threading.Event()

    def _write_events():
        if cfg.get("events_path"):
            tmp = cfg["events_path"] + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(events, fh)
            os.replace(tmp, cfg["events_path"])

    def _watch_stdin():
        try:
            sys.stdin.read()
        finally:
            stop_event.set()
            try:
                srv.close()
            except Exception:
                pass

    srv.settimeout(0.2)
    threading.Thread(target=_watch_stdin, daemon=True).start()
    workers = []
    while not stop_event.is_set():
        try:
            conn, _addr = srv.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        t = threading.Thread(target=_serve_client, args=(conn, host_key, cfg, events), daemon=True)
        t.start()
        workers.append(t)

    for t in workers:
        t.join(timeout=2.0)

    _write_events()


if __name__ == "__main__":
    main()
''';

Future<bool> _hasPythonParamiko() async {
  try {
    final result = await Process.run(
      'python3',
      const <String>['-c', 'import paramiko; print(paramiko.Ed25519Key.__name__)'],
    );
    return result.exitCode == 0;
  } on Object {
    return false;
  }
}

final class _LoopbackSshServerHandle {
  _LoopbackSshServerHandle._({
    required this.process,
    required this.port,
    required this.eventsPath,
  });

  final Process process;
  final int port;
  final String eventsPath;

  static Future<_LoopbackSshServerHandle> start({
    required Directory tempDir,
    required String serverScriptPath,
    required String hostKeyMode,
    required String username,
    required Uint8List expectedClientPubKeyBlob,
    required String sftpRoot,
    String? hostKeyPem,
  }) async {
    final id = DateTime.now().microsecondsSinceEpoch;
    String? pemPath;
    if (hostKeyPem != null) {
      pemPath = p.join(tempDir.path, 'host_key_$id.pem');
      await File(pemPath).writeAsString(hostKeyPem);
    }
    final eventsPath = p.join(tempDir.path, 'events_$id.json');
    final cfgPath = p.join(tempDir.path, 'cfg_$id.json');
    await File(cfgPath).writeAsString(
      jsonEncode(<String, Object?>{
        'host_key_mode': hostKeyMode,
        'host_key_pem_path': pemPath,
        'username': username,
        'expected_client_pubkey_blob_b64': base64Encode(expectedClientPubKeyBlob),
        'sftp_root': sftpRoot,
        'events_path': eventsPath,
      }),
    );

    final proc = await Process.start(
      'python3',
      <String>[serverScriptPath, cfgPath],
    );
    final stderrBuf = StringBuffer();
    proc.stderr.transform(utf8.decoder).listen(stderrBuf.write);

    final readyLine = await proc.stdout
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .first
        .timeout(
          const Duration(seconds: 10),
          onTimeout: () => throw StateError(
            'Loopback SSH server startup timed out. stderr=$stderrBuf',
          ),
        );
    final ready = jsonDecode(readyLine) as Map<String, Object?>;
    final port = ready['port']! as int;

    return _LoopbackSshServerHandle._(
      process: proc,
      port: port,
      eventsPath: eventsPath,
    );
  }

  Future<List<Map<String, Object?>>> stopAndReadEvents() async {
    try {
      await process.stdin.close();
    } on Object {
      // Process may already have exited.
    }
    await process.exitCode.timeout(
      const Duration(seconds: 5),
      onTimeout: () {
        process.kill();
        return process.exitCode;
      },
    );
    final eventsFile = File(eventsPath);
    if (!await eventsFile.exists()) return const <Map<String, Object?>>[];
    final decoded = jsonDecode(await eventsFile.readAsString()) as List<Object?>;
    return decoded.cast<Map<String, Object?>>();
  }
}

void main() {
  const keyService = Ed25519KeyService();

  late Directory tempDir;
  late String serverScriptPath;
  late bool paramikoAvailable;

  setUpAll(() async {
    paramikoAvailable = await _hasPythonParamiko();
    tempDir = await Directory.systemTemp.createTemp('sftp_drive_ssh2_e2e_');
    serverScriptPath = p.join(tempDir.path, 'loopback_ssh_server.py');
    await File(serverScriptPath).writeAsString(_paramikoServerScript);
  });

  tearDownAll(() async {
    if (await tempDir.exists()) {
      await tempDir.delete(recursive: true);
    }
  });

  test('real TCP SSH2 Ed25519 handshake, wire-blob verification, publickey auth, and SFTP round-trip succeed', () async {
    if (!paramikoAvailable) {
      fail('python3 + paramiko is required to run the real SSH2 loopback E2E test');
    }

    final serverHostIdentity =
        await keyService.generateIdentity(deviceLabel: 'loopback-server');
    final clientIdentity =
        await keyService.generateIdentity(deviceLabel: 'loopback-client');
    final sftpRoot = Directory(p.join(tempDir.path, 'sftp_ok'));
    await sftpRoot.create(recursive: true);

    final server = await _LoopbackSshServerHandle.start(
      tempDir: tempDir,
      serverScriptPath: serverScriptPath,
      hostKeyMode: 'ed25519',
      hostKeyPem: serverHostIdentity.privateKeyPem,
      username: 'junlin',
      expectedClientPubKeyBlob: clientIdentity.publicKeyWireBlob,
      sftpRoot: sftpRoot.path,
    );

    final connector = Dartssh2SftpConnector(
      identityProvider: () => clientIdentity,
    );
    final session = await connector.connect(
      SftpConnectParams(
        endpoint: EndpointAddress(host: '127.0.0.1', port: server.port),
        username: 'junlin',
        expectedHostKeyFingerprint: serverHostIdentity.fingerprintSha256,
        timeout: const Duration(seconds: 10),
      ),
    );

    try {
      await session.createDirectory('/docs');
      final payload = Uint8List.fromList(utf8.encode('hello-real-ssh2-sftp'));
      final writeHandle =
          await session.openFile('/docs/hello.part', SftpOpenMode.writeTruncate);
      await writeHandle.write(payload);
      await writeHandle.close();

      await session.rename('/docs/hello.part', '/docs/hello.txt');
      final entries = await session.listDirectory('/docs');
      expect(entries.map((e) => e.name), contains('hello.txt'));

      final st = await session.stat('/docs/hello.txt');
      expect(st.sizeBytes, payload.length);

      final readHandle =
          await session.openFile('/docs/hello.txt', SftpOpenMode.read);
      final readBack = await readHandle.read(length: payload.length, offset: 0);
      await readHandle.close();
      expect(readBack, payload);

      await session.removeFile('/docs/hello.txt');
      await session.removeDirectory('/docs');
    } finally {
      await session.close();
    }

    final events = await server.stopAndReadEvents();
    final authEvents =
        events.where((e) => e['event'] == 'publickey_auth').toList();
    expect(authEvents, isNotEmpty);
    expect(authEvents.first['user'], 'junlin');
    expect(authEvents.first['key_type'], 'ssh-ed25519');
    expect(authEvents.first['matched'], isTrue);
    expect(events.where((e) => e['event'] == 'password_attempt'), isEmpty);
  });

  test('real TCP SSH2 KEX rejects mismatched Ed25519 host key with HostKeyVerificationException', () async {
    if (!paramikoAvailable) {
      fail('python3 + paramiko is required to run the real SSH2 loopback E2E test');
    }

    final expectedHostIdentity =
        await keyService.generateIdentity(deviceLabel: 'expected-host');
    final mitmHostIdentity =
        await keyService.generateIdentity(deviceLabel: 'mitm-host');
    final clientIdentity =
        await keyService.generateIdentity(deviceLabel: 'client-mitm');
    final sftpRoot = Directory(p.join(tempDir.path, 'sftp_mitm'));
    await sftpRoot.create(recursive: true);

    final server = await _LoopbackSshServerHandle.start(
      tempDir: tempDir,
      serverScriptPath: serverScriptPath,
      hostKeyMode: 'ed25519',
      hostKeyPem: mitmHostIdentity.privateKeyPem,
      username: 'junlin',
      expectedClientPubKeyBlob: clientIdentity.publicKeyWireBlob,
      sftpRoot: sftpRoot.path,
    );

    final connector = Dartssh2SftpConnector(
      identityProvider: () => clientIdentity,
    );
    try {
      await expectLater(
        () => connector.connect(
          SftpConnectParams(
            endpoint: EndpointAddress(host: '127.0.0.1', port: server.port),
            username: 'junlin',
            expectedHostKeyFingerprint: expectedHostIdentity.fingerprintSha256,
            timeout: const Duration(seconds: 10),
          ),
        ),
        throwsA(
          isA<HostKeyVerificationException>()
              .having(
                (e) => e.expectedFingerprint,
                'expectedFingerprint',
                expectedHostIdentity.fingerprintSha256,
              )
              .having(
                (e) => e.actualFingerprint,
                'actualFingerprint',
                mitmHostIdentity.fingerprintSha256,
              )
              .having((e) => e.hostKeyType, 'hostKeyType', 'ssh-ed25519'),
        ),
      );
    } finally {
      final events = await server.stopAndReadEvents();
      // Must abort during KEX before ever attempting publickey or password auth.
      expect(events.where((e) => e['event'] == 'publickey_auth'), isEmpty);
      expect(events.where((e) => e['event'] == 'password_attempt'), isEmpty);
    }
  });

  test('real TCP SSH2 auth rejects unauthorized client key without password fallback', () async {
    if (!paramikoAvailable) {
      fail('python3 + paramiko is required to run the real SSH2 loopback E2E test');
    }

    final hostIdentity =
        await keyService.generateIdentity(deviceLabel: 'auth-host');
    final allowedClientIdentity =
        await keyService.generateIdentity(deviceLabel: 'allowed-client');
    final rogueClientIdentity =
        await keyService.generateIdentity(deviceLabel: 'rogue-client');
    final sftpRoot = Directory(p.join(tempDir.path, 'sftp_auth'));
    await sftpRoot.create(recursive: true);

    final server = await _LoopbackSshServerHandle.start(
      tempDir: tempDir,
      serverScriptPath: serverScriptPath,
      hostKeyMode: 'ed25519',
      hostKeyPem: hostIdentity.privateKeyPem,
      username: 'junlin',
      expectedClientPubKeyBlob: allowedClientIdentity.publicKeyWireBlob,
      sftpRoot: sftpRoot.path,
    );

    final connector = Dartssh2SftpConnector(
      identityProvider: () => rogueClientIdentity,
    );
    try {
      await expectLater(
        () => connector.connect(
          SftpConnectParams(
            endpoint: EndpointAddress(host: '127.0.0.1', port: server.port),
            username: 'junlin',
            expectedHostKeyFingerprint: hostIdentity.fingerprintSha256,
            timeout: const Duration(seconds: 10),
          ),
        ),
        throwsA(isA<ConnectionFailedException>()),
      );
    } finally {
      final events = await server.stopAndReadEvents();
      final authEvents =
          events.where((e) => e['event'] == 'publickey_auth').toList();
      expect(authEvents, isNotEmpty);
      expect(authEvents.every((e) => e['matched'] == false), isTrue);
      expect(events.where((e) => e['event'] == 'password_attempt'), isEmpty);
    }
  });

  test('real TCP SSH2 KEX rejects server offering only RSA host key', () async {
    if (!paramikoAvailable) {
      fail('python3 + paramiko is required to run the real SSH2 loopback E2E test');
    }

    final expectedHostIdentity =
        await keyService.generateIdentity(deviceLabel: 'ed25519-only-expected');
    final clientIdentity =
        await keyService.generateIdentity(deviceLabel: 'ed25519-only-client');
    final sftpRoot = Directory(p.join(tempDir.path, 'sftp_rsa'));
    await sftpRoot.create(recursive: true);

    final server = await _LoopbackSshServerHandle.start(
      tempDir: tempDir,
      serverScriptPath: serverScriptPath,
      hostKeyMode: 'rsa',
      username: 'junlin',
      expectedClientPubKeyBlob: clientIdentity.publicKeyWireBlob,
      sftpRoot: sftpRoot.path,
    );

    final connector = Dartssh2SftpConnector(
      identityProvider: () => clientIdentity,
    );
    try {
      await expectLater(
        () => connector.connect(
          SftpConnectParams(
            endpoint: EndpointAddress(host: '127.0.0.1', port: server.port),
            username: 'junlin',
            expectedHostKeyFingerprint: expectedHostIdentity.fingerprintSha256,
            timeout: const Duration(seconds: 10),
          ),
        ),
        throwsA(isA<ConnectionFailedException>()),
      );
    } finally {
      final events = await server.stopAndReadEvents();
      expect(events.where((e) => e['event'] == 'publickey_auth'), isEmpty);
      expect(events.where((e) => e['event'] == 'password_attempt'), isEmpty);
    }
  });
}
