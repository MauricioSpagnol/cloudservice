#!/usr/bin/env python3
# Copyright (c) 2026 The CSCoin Developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php.
"""CSApp v2 rules on an isolated regtest daemon: owner signature, fee, replay, reorg, persistence.

    python3 qa/rpc-tests/csapp_v2.py            # uses ./src/csd and ./src/cs-cli

Exit code 0 only when every check passed.
"""
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CSD = os.path.join(ROOT, "src", "csd")
CLI = os.path.join(ROOT, "src", "cs-cli")
RPCPORT, P2PPORT = 28655, 28656
ACTIVATION = 130

REGISTER, UPDATE, STOP = 1, 2, 3
passed, failed = [], []


class Node:
    def __init__(self, datadir):
        self.datadir = datadir

    def start(self, *extra):
        subprocess.check_call(
            [CSD, "-regtest", "-datadir=" + self.datadir, "-daemon", "-rpcport=%d" % RPCPORT,
             "-port=%d" % P2PPORT, "-listen=0", "-connect=0", "-txindex=1", "-regtestzelhash=0",
             "-csappv2height=%d" % ACTIVATION] + list(extra),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.time() + 90
        while time.time() < deadline:
            try:
                self.rpc("getblockcount")
                return
            except RuntimeError:
                time.sleep(1)
        raise SystemExit("csd did not start; see %s/regtest/debug.log" % self.datadir)

    def stop(self):
        try:
            self.rpc("stop")
        except RuntimeError:
            return
        pidfile = os.path.join(self.datadir, "regtest", "csd.pid")
        deadline = time.time() + 60
        while time.time() < deadline:
            done = subprocess.run([CLI, "-regtest", "-datadir=" + self.datadir, "-rpcport=%d" % RPCPORT,
                                   "getblockcount"], capture_output=True).returncode != 0
            if done and not os.path.exists(pidfile):
                time.sleep(2)
                return
            time.sleep(1)

    def rpc(self, method, *params):
        args = [p if isinstance(p, str) else json.dumps(p) for p in params]
        out = subprocess.run([CLI, "-regtest", "-datadir=" + self.datadir, "-rpcport=%d" % RPCPORT, method] + args,
                             capture_output=True, text=True, timeout=600)
        if out.returncode != 0:
            raise RuntimeError(out.stderr.strip() or out.stdout.strip())
        text = out.stdout.strip()
        try:
            return json.loads(text)
        except ValueError:
            return text

    def mine(self, n=1):
        return self.rpc("generate", n)

    def app(self, dep_id):
        for a in self.rpc("listcsapps"):
            if a["deployment_id"] == dep_id:
                return a
        return None


def check(name, ok, detail=""):
    (passed if ok else failed).append(name)
    print("%s  %s%s" % ("PASS" if ok else "FAIL", name, "" if ok or not detail else "  -> %s" % detail))


def rejected(node, raw, reason):
    """True when sendrawtransaction refuses the tx with `reason`."""
    try:
        node.rpc("sendrawtransaction", raw)
    except RuntimeError as e:
        return reason in str(e), str(e)
    return False, "accepted"


def varint(n):
    if n < 253:
        return struct.pack("<B", n)
    return b"\xfd" + struct.pack("<H", n)


def pstr(b):
    b = b.encode() if isinstance(b, str) else b
    return varint(len(b)) + b


def forge(ntype, dep_id, owner, spec="", ip="", amount=0, sig=b"\x1f" + b"\x01" * 64):
    raw = struct.pack("<i", 7) + struct.pack("<b", ntype) + pstr(dep_id) + pstr(owner)
    if ntype == REGISTER:
        raw += pstr(spec) + pstr(ip) + struct.pack("<q", amount)
    elif ntype == UPDATE:
        raw += pstr(spec)
    return (raw + pstr(sig)).hex()


def main():
    datadir = tempfile.mkdtemp(prefix="csapp_v2_")
    with open(os.path.join(datadir, "cs.conf"), "w") as f:
        f.write("rpcuser=t\nrpcpassword=t\n")
    open(os.path.join(datadir, "cscoin.conf"), "w").close()
    node = Node(datadir)
    node.start()
    try:
        run(node)
    finally:
        node.stop()
        if not failed:
            shutil.rmtree(datadir, ignore_errors=True)
        else:
            print("datadir kept: %s" % datadir)
    print("\n%d passed, %d failed" % (len(passed), len(failed)))
    return 1 if failed else 0


def run(node):
    node.mine(110)
    owner = node.rpc("getnewaddress")
    attacker = node.rpc("getnewaddress")

    # ── before activation: the defect, reproduced ───────────────────────────
    node.rpc("sendrawtransaction", forge(REGISTER, "forged-old", owner, '{"name":"x"}', "", 100000000))
    node.mine(1)
    check("antes da ativacao: registro com assinatura falsa e aceito (defeito reproduzido)",
          node.app("forged-old") is not None)
    node.rpc("registercsapp", "legacy", '{"name":"legacy"}', owner, 1)
    node.mine(1)
    node.rpc("sendrawtransaction", forge(STOP, "legacy", attacker))
    node.mine(1)
    check("antes da ativacao: um terceiro para o app de outro (defeito reproduzido)",
          node.app("legacy")["status"] == "STOPPED")

    node.mine(ACTIVATION - node.rpc("getblockcount"))

    # ── after activation: forged transactions are refused ───────────────────
    ok, why = rejected(node, forge(REGISTER, "forged-new", owner, '{"name":"x"}', "", 100000000), "csapp-signature")
    check("registro com assinatura falsa e recusado", ok, why)
    ok, why = rejected(node, forge(STOP, "legacy", attacker), "csapp-not-owner")
    check("parada por quem nao e dono e recusada", ok, why)
    ok, why = rejected(node, forge(STOP, "legacy", owner), "csapp-signature")
    check("parada com assinatura falsa e recusada", ok, why)
    ok, why = rejected(node, forge(UPDATE, "legacy", owner, '{"name":"evil"}'), "csapp-signature")
    check("alteracao com assinatura falsa e recusada", ok, why)
    ok, why = rejected(node, forge(STOP, "does-not-exist", owner), "csapp-unknown-app")
    check("parada de app inexistente e recusada", ok, why)

    # ── legitimate life cycle ───────────────────────────────────────────────
    balance_before = node.rpc("getbalance")
    txid = node.rpc("registercsapp", "app-1", '{"name":"v1"}', owner, 1)["txid"]
    node.mine(1)
    if node.app("app-1") is None:  # the register waits for its fee output to confirm
        node.mine(1)
    app = node.app("app-1")
    check("registro legitimo entra na chain", app is not None and app["status"] == "RUNNING", app)
    check("registro cobra taxa", node.rpc("getrawtransaction", txid, 1) is not None
          and app["ip"].startswith("fee="), app and app["ip"])
    assert balance_before is not None

    ok, why = rejected(node, forge(REGISTER, "app-1", owner, '{"name":"y"}', "", 1), "csapp-duplicate")
    check("registro repetido do mesmo id e recusado", ok, why)

    fee_ref = app["ip"]
    ok, why = rejected(node, forge(REGISTER, "thief", owner, '{"name":"y"}', fee_ref, 1), "csapp-signature")
    check("taxa de um app nao serve para outro sem a assinatura", ok, why)
    try:
        node.rpc("registercsapp", "too-big", json.dumps({"name": "x" * 20000}), owner, 1)
        check("spec grande demais e recusado", False, "accepted")
    except RuntimeError as e:
        check("spec grande demais e recusado", "too large" in str(e), e)

    node.mine(1)
    upd1 = node.rpc("updatecsapp", "app-1", '{"name":"v2"}', owner)["txid"]
    try:
        node.rpc("updatecsapp", "app-1", '{"name":"v2b"}', owner)
        check("segunda alteracao pendente do mesmo app e recusada", False, "accepted")
    except RuntimeError as e:
        check("segunda alteracao pendente do mesmo app e recusada", True)
    node.mine(1)
    check("alteracao legitima aplicada", node.app("app-1")["spec"] == '{"name":"v2"}', node.app("app-1"))
    old_update = node.rpc("getrawtransaction", upd1)

    node.rpc("updatecsapp", "app-1", '{"name":"v3"}', owner)
    node.mine(1)
    ok, why = rejected(node, old_update, "csapp-signature")
    check("repetir uma alteracao antiga (replay) e recusado", ok, why)
    check("spec continua o mais novo", node.app("app-1")["spec"] == '{"name":"v3"}')

    try:
        node.rpc("stopcsapp", "app-1", attacker)
        check("RPC recusa parar app alheio", False, "accepted")
    except RuntimeError as e:
        check("RPC recusa parar app alheio", "not the owner" in str(e), e)
    node.rpc("stopcsapp", "app-1", owner)
    node.mine(1)
    check("parada legitima aplicada", node.app("app-1")["status"] == "STOPPED")

    # ── reorg restores the previous state ───────────────────────────────────
    node.rpc("updatecsapp", "app-1", '{"name":"v4","csapp_resume":true}', owner)
    block = node.mine(1)[0]
    after = node.app("app-1")
    check("retomada (csapp_resume) volta a RUNNING", after["status"] == "RUNNING", after)
    node.rpc("invalidateblock", block)
    before = node.app("app-1")
    check("reorg: spec e status anteriores voltam",
          before["status"] == "STOPPED" and before["spec"] == '{"name":"v3"}', before)
    node.rpc("reconsiderblock", block)
    check("reorg: reconectar o bloco reaplica", node.app("app-1") == after, node.app("app-1"))

    reg_block = node.rpc("getblockhash", node.app("app-1")["registered_at"])
    snapshot = sorted(node.rpc("listcsapps"), key=lambda a: a["deployment_id"])
    node.rpc("invalidateblock", reg_block)
    check("reorg: desfazer o registro remove o app", node.app("app-1") is None)
    node.rpc("reconsiderblock", reg_block)
    check("reorg: estado completo volta igual",
          sorted(node.rpc("listcsapps"), key=lambda a: a["deployment_id"]) == snapshot)

    # ── persistence ─────────────────────────────────────────────────────────
    node.stop()
    node.start()
    check("apps sobrevivem ao reinicio sem rebuild",
          sorted(node.rpc("listcsapps"), key=lambda a: a["deployment_id"]) == snapshot)
    check("o reinicio carregou do disco", "app(s) loaded from disk" in read_log(node))
    node.rpc("rebuildcsappdb")
    check("rebuild da chain da o mesmo estado",
          sorted(node.rpc("listcsapps"), key=lambda a: a["deployment_id"]) == snapshot)
    csapps = os.path.join(node.datadir, "regtest", "csapps")
    node.stop()
    shutil.rmtree(csapps)
    node.start()
    check("banco de apps apagado e reconstruido no boot", apps(node) == snapshot, apps(node))

    # cache behind the chain (crash before the cache reached the disk)
    node.stop()
    old_copy = os.path.join(node.datadir, "csapps.old")
    shutil.copytree(csapps, old_copy)
    node.start()
    node.rpc("registercsapp", "app-2", '{"name":"later"}', owner, 1)
    node.mine(2)
    newer = apps(node)
    node.stop()
    new_copy = os.path.join(node.datadir, "csapps.new")
    shutil.copytree(csapps, new_copy)
    shutil.rmtree(csapps)
    shutil.copytree(old_copy, csapps)
    node.start()
    check("cache atrasado avanca so os blocos que faltam", apps(node) == newer and "CSApp: resynced" in read_log(node),
          apps(node))

    # cache ahead of the chain (the chain lost blocks the cache already had)
    node.rpc("invalidateblock", node.rpc("getblockhash", node.app("app-2")["registered_at"]))
    check("reorg remove o app registrado depois", node.app("app-2") is None)
    node.stop()
    shutil.rmtree(csapps)
    shutil.copytree(new_copy, csapps)
    node.start()
    check("cache adiantado desfaz os blocos fora da chain",
          node.app("app-2") is None and apps(node) == snapshot and "(1 app(s) reverted first)" in read_log(node), apps(node))


def apps(node):
    return sorted(node.rpc("listcsapps"), key=lambda a: a["deployment_id"])


def read_log(node):
    return open(os.path.join(node.datadir, "regtest", "debug.log"), errors="replace").read()


if __name__ == "__main__":
    sys.exit(main())
