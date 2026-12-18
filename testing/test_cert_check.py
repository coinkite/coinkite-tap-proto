#
# (c) Copyright 2026 by Coinkite Inc. This file is covered by license found in COPYING-CC.
#
import os

import pytest

from cktap.compat import CT_ecdh, CT_pick_keypair, CT_sign, sha256s
from cktap.constants import ADDR_TRIM, CARD_NONCE_SIZE, FACTORY_ROOT_KEYS, SW_OKAY
from cktap.proto import CKTapCard
from cktap.utils import render_address, xor_bytes


class SignedCard:
    is_emulator = False

    def __init__(self, monkeypatch, *, tapsigner=True, sealed=False, version='1.0.3'):
        root_key, self.root = CT_pick_keypair()
        batch_key, batch_pub = CT_pick_keypair()
        self.key, self.pub = CT_pick_keypair()
        self.slot_key, self.slot_pub = CT_pick_keypair()
        self.chain = [
            CT_sign(batch_key, sha256s(self.pub), recoverable=True),
            CT_sign(root_key, sha256s(batch_pub), recoverable=True),
        ]
        monkeypatch.setitem(FACTORY_ROOT_KEYS, self.root, 'Test root')
        self.status = dict(proto=1, ver=version, pubkey=self.pub, tapsigner=tapsigner,
                           card_nonce=os.urandom(CARD_NONCE_SIZE))
        if tapsigner:
            self.status.update(path=[], num_backups=0)
        else:
            self.status['slots'] = (0, 10)
            if sealed:
                addr = render_address(self.slot_pub)
                self.status['addr'] = addr[:ADDR_TRIM] + '___' + addr[-ADDR_TRIM:]
        self.commands = []

    def send(self, cmd, **args):
        self.commands.append(cmd)
        if cmd == 'status':
            return SW_OKAY, self.status.copy()
        if cmd == 'certs':
            return SW_OKAY, dict(cert_chain=self.chain)
        if cmd == 'xpub':
            pytest.fail('Authenticated command sent to an unverified card')
        if cmd == 'dump':
            session = CT_ecdh(args['epubkey'], self.key)
            mask = xor_bytes(session, sha256s(self.status['card_nonce'] + b'dump'))
            assert args['xcvc'] == xor_bytes(b'123456', mask[:6])
            return SW_OKAY, {}
        if cmd == 'read' and not self.status['tapsigner'] and 'addr' not in self.status:
            return SW_OKAY, dict(error='bad state', code=406)

        msg = b'OPENDIME' + self.status['card_nonce'] + args['nonce']
        nonce = os.urandom(CARD_NONCE_SIZE)
        self.status['card_nonce'] = nonce
        if cmd == 'check':
            if 'addr' in self.status and self.status['ver'] != '0.9.0':
                msg += self.slot_pub
            return SW_OKAY, dict(auth_sig=CT_sign(self.key, sha256s(msg)), card_nonce=nonce)

        assert cmd == 'read'
        pub = self.slot_pub
        if self.status['tapsigner']:
            session = CT_ecdh(args['epubkey'], self.key)
            pub = pub[:1] + xor_bytes(pub[1:], session)
        sig = CT_sign(self.slot_key, sha256s(msg + bytes([0])))
        return SW_OKAY, dict(pubkey=pub, sig=sig, card_nonce=nonce)


@pytest.mark.parametrize('explicit', [True, False])
def test_changed_card_key(monkeypatch, explicit):
    tr = SignedCard(monkeypatch)
    _, tr.status['pubkey'] = CT_pick_keypair()
    card = CKTapCard(tr)
    tr.status['pubkey'] = tr.pub
    with pytest.raises(RuntimeError, match='Card pubkey mismatch'):
        if explicit:
            card.certificate_check()
        else:
            card.get_xpub('123456')


def test_untrusted_root_blocks_cvc(monkeypatch):
    tr = SignedCard(monkeypatch)
    monkeypatch.delitem(FACTORY_ROOT_KEYS, tr.root)
    monkeypatch.setattr('cktap.proto.calc_xcvc', lambda *args: pytest.fail('CVC encrypted too soon'))
    with pytest.raises(RuntimeError, match='not from Coinkite'):
        CKTapCard(tr).get_xpub('123456')


def test_failed_recheck_clears_cache(monkeypatch):
    tr = SignedCard(monkeypatch)
    card = CKTapCard(tr)
    card.certificate_check()
    monkeypatch.delitem(FACTORY_ROOT_KEYS, tr.root)
    with pytest.raises(RuntimeError, match='not from Coinkite'):
        card.certificate_check()
    with pytest.raises(RuntimeError, match='not from Coinkite'):
        card.get_xpub('123456')


@pytest.mark.parametrize('version', ['0.9.0', '1.0.3'])
def test_tapsigner_read_uses_post_check_nonce(monkeypatch, version):
    tr = SignedCard(monkeypatch, version=version)
    card = CKTapCard(tr)
    assert card.get_pubkey('123456') == tr.slot_pub
    assert tr.commands.index('check') < tr.commands.index('read')


@pytest.mark.parametrize('version, sealed', [('1.0.3', True), ('1.0.3', False), ('0.9.0', True)])
def test_satscard_checks_once_before_auth(monkeypatch, version, sealed):
    tr = SignedCard(monkeypatch, tapsigner=False, version=version, sealed=sealed)
    card = CKTapCard(tr)
    for _ in range(2):
        card.send_auth('dump', '123456', slot=0)
    assert tr.commands.index('check') < tr.commands.index('dump')
    assert tr.commands.count('check') == 1


def test_emulator_skips_automatic_check(monkeypatch):
    tr = SignedCard(monkeypatch)
    tr.is_emulator = True
    assert CKTapCard(tr).get_pubkey('123456') == tr.slot_pub
    assert 'check' not in tr.commands
