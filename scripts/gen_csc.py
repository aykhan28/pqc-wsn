#!/usr/bin/env python3
"""Generate a headless Cooja simulation (.csc) for the pqc-wsn node.

Topology: a linear chain of N Cooja (native) motes spaced D metres apart under
UDGM with a 50 m transmission range and a 100 m interference range, so every
node only reaches its direct neighbours: node 1 (RPL root, KEM-Auth responder)
... node N (initiator) gives N-1 hops.

The ScriptRunner test script copies every PQCW_* line to the Cooja test log
and declares success once every node has printed PQCW_END.

Usage:
  scripts/gen_csc.py --cfg kem_auth_pqfrag --mac csma [--nodes 4] [--spacing 40]
                     [--loss 0.0] [--timeout-s 900] -o out.csc
"""
import argparse
import os
from xml.sax.saxutils import escape

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
NODE_SRC = os.path.join(ROOT, "src", "node", "pqc-node.c")

INTERFACES = [
    "org.contikios.cooja.interfaces.Position",
    "org.contikios.cooja.interfaces.Battery",
    "org.contikios.cooja.contikimote.interfaces.ContikiVib",
    "org.contikios.cooja.contikimote.interfaces.ContikiMoteID",
    "org.contikios.cooja.contikimote.interfaces.ContikiRS232",
    "org.contikios.cooja.contikimote.interfaces.ContikiBeeper",
    "org.contikios.cooja.interfaces.RimeAddress",
    "org.contikios.cooja.interfaces.IPAddress",
    "org.contikios.cooja.contikimote.interfaces.ContikiRadio",
    "org.contikios.cooja.contikimote.interfaces.ContikiButton",
    "org.contikios.cooja.contikimote.interfaces.ContikiPIR",
    "org.contikios.cooja.contikimote.interfaces.ContikiClock",
    "org.contikios.cooja.contikimote.interfaces.ContikiLED",
    "org.contikios.cooja.contikimote.interfaces.ContikiCFS",
    "org.contikios.cooja.contikimote.interfaces.ContikiEEPROM",
    "org.contikios.cooja.interfaces.Mote2MoteRelations",
    "org.contikios.cooja.interfaces.MoteAttributes",
]

SCRIPT = """TIMEOUT({timeout_ms});
var ended = {{}};
var nended = 0;
while(true) {{
  if(msg.indexOf('PQCW_') == 0) {{
    log.log(time + ':' + id + ':' + msg + '\\n');
  }}
  if(msg.indexOf('PQCW_END') == 0 && !ended[id]) {{
    ended[id] = 1;
    nended++;
    if(nended == {nodes}) {{
      log.testOK();
    }}
  }}
  YIELD();
}}
"""


def build(args):
    make_vars = f"PQCW_CFG={args.cfg} PQCW_MAC={args.mac} PQCW_LEVEL={args.level} PQCW_K={args.k}"
    commands = (f"$(MAKE) TARGET=cooja clean\n"
                f"$(MAKE) -j$(CPUS) pqc-node.cooja TARGET=cooja {make_vars}")
    motes = []
    for i in range(1, args.nodes + 1):
        motes.append(f"""      <mote>
        <interface_config>
          org.contikios.cooja.interfaces.Position
          <pos x="{(i - 1) * args.spacing:.1f}" y="0.0" />
        </interface_config>
        <interface_config>
          org.contikios.cooja.contikimote.interfaces.ContikiMoteID
          <id>{i}</id>
        </interface_config>
      </mote>""")
    ifaces = "\n".join(f"      <moteinterface>{x}</moteinterface>" for x in INTERFACES)
    script = SCRIPT.format(timeout_ms=args.timeout_s * 1000, nodes=args.nodes)
    ratio = 1.0 - args.loss
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<simconf version="2022112801">
  <simulation>
    <title>pqc-wsn {args.cfg} {args.mac} {args.nodes - 1}-hop</title>
    <randomseed>generated</randomseed>
    <motedelay_us>1000000</motedelay_us>
    <radiomedium>
      org.contikios.cooja.radiomediums.UDGM
      <transmitting_range>50.0</transmitting_range>
      <interference_range>100.0</interference_range>
      <success_ratio_tx>1.0</success_ratio_tx>
      <success_ratio_rx>{ratio:.3f}</success_ratio_rx>
    </radiomedium>
    <events>
      <logoutput>40000</logoutput>
    </events>
    <motetype>
      org.contikios.cooja.contikimote.ContikiMoteType
      <description>pqc-node {args.cfg} {args.mac}</description>
      <source>{escape(NODE_SRC)}</source>
      <commands>{escape(commands)}</commands>
{ifaces}
{chr(10).join(motes)}
    </motetype>
  </simulation>
  <plugin>
    org.contikios.cooja.plugins.ScriptRunner
    <plugin_config>
      <script>{escape(script)}</script>
      <active>true</active>
    </plugin_config>
  </plugin>
</simconf>
"""


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--cfg", required=True,
                   choices=["baseline_sig", "kem_auth_raw", "kem_auth_pqfrag", "full_adaptive"])
    p.add_argument("--mac", required=True, choices=["csma", "tsch"])
    p.add_argument("--nodes", type=int, default=4)
    p.add_argument("--spacing", type=float, default=40.0)
    p.add_argument("--loss", type=float, default=0.0, help="UDGM per-reception loss probability")
    p.add_argument("--level", type=int, default=0, choices=[0, 1, 2],
                   help="fixed ephemeral level for non-adaptive configs (0=512)")
    p.add_argument("--k", type=int, default=2, help="fixed PQ-Frag block span")
    p.add_argument("--timeout-s", type=int, default=900)
    p.add_argument("-o", "--output", required=True)
    args = p.parse_args()
    with open(args.output, "w", encoding="utf-8") as f:
        f.write(build(args))


if __name__ == "__main__":
    main()
