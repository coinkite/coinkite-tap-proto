#
# (c) Copyright 2021 by Coinkite Inc. This file is covered by license found in COPYING-CC.
#
#
from cktap.sweep import NetConnection, UTXO, UTXOList

def test_useragent():
    conn = NetConnection('https://httpbin.io')
    assert conn.is_tor

    # Verify the exit with the same session used for the header check.
    check = conn.ses.get('https://check.torproject.org/api/ip', timeout=30)
    check.raise_for_status()
    assert check.json()['IsTor'] is True

    headers = conn.get_json('/headers', timeout=30)['headers']
    assert 'user-agent' not in {name.lower() for name in headers}

def test_fetch():
    # weak, fragile but better-than-nothing testcase
    addr='tb1q39xdpaq5utt9f6pn7zvw5qwf6hweukwqm4avgp'
    ul = UTXOList(addr)
    assert ul.addr == addr
    ul.fetch()
    assert ul.confirmed_balance() == 719_394

# EOF
