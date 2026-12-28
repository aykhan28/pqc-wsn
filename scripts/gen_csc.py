#!/usr/bin/env python3
"""Generate a headless Cooja simulation (.csc) for the pqc-wsn node.

Topology: a linear chain of hops+1 Cooja (native) motes spaced `spacing`
metres apart under UDGM (50 m transmission range, 100 m interference
range), so every node only reaches its direct neighbours. Node 1 is the RPL
root and responder, node hops+1 the initiator.

Channel: UDGM's reception success at distance d is
    1 - (d / R_tx)^2 * (1 - SUCCESS_RATIO_RX),
so SUCCESS_RATIO_RX is derived from the requested per-link success `link_prr`
(e.g. 0.85 -> 0.765625 at 40 m).

The firmware is prebuilt (scripts/run_experiments.py builds one per system
and MAC). Cooja always loads <source dir>/build/cooja/<random id>.cooja, so
the generator writes a per-run directory with a placeholder source and a
two-line makefile whose "build" copies the prebuilt firmware to the path
Cooja passes in LIBNAME. Runs therefore never compile and never share files.

The test script
  * configures roles and scenarios over the serial line,
  * requests PQCW_TM snapshots from every node when the initiator becomes
    ready (tag r), when each handshake starts (b<seq>) and ends (e<seq>),
  * declares success once every node has printed snapshot e<last>.
"""
import argparse
import os
from xml.sax.saxutils import escape

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
NODE_SRC = os.path.join(ROOT, "src", "node", "pqc-node.c")
R_TX, R_INT = 50.0, 100.0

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

# JavaScript (Cooja ScriptRunner). {init_cmds}/{atk_cmds}: JS string arrays.
SCRIPT = """TIMEOUT({timeout_ms});
var N = {nodes};
var INIT = N;
var ATK = {atk_node};
var initCmds = {init_cmds};
var atkCmds = {atk_cmds};
var allCmds = {all_cmds};
var booted = 0;
var lastSeq = -1;
var allDone = false;
var tailSent = false;
var tailTags = 0;
var endTags = {{}};
var pendSeq = -1;
var pendSid = "";
var respSids = {{}};
function endSnapshot(s) {{
  if(pendSeq == s) {{
    pendSeq = -1;
    lastSeq = s;
    endTags = {{}};
    sendAll('tm e' + s);
  }}
}}
var prrAt = {prr_map};
function sendAll(cmd) {{
  var motes = sim.getMotes();
  for(var i = 0; i < motes.length; i++) {{
    motes[i].getInterfaces().getSerialPort().writeString(cmd + "\\n");
  }}
}}
function sendTo(nid, cmd) {{
  sim.getMoteWithID(nid).getInterfaces().getSerialPort().writeString(cmd + "\\n");
}}
while(true) {{
  if({log_all} || msg.indexOf('PQCW_') == 0) {{
    log.log(time + ':' + id + ':' + msg + '\\n');
  }}
  if(msg.indexOf('PQCW_BOOT') == 0) {{
    booted++;
    if(booted == N) {{
      for(var a = 0; a < allCmds.length; a++) sendAll(allCmds[a]);
      for(var i = 0; i < initCmds.length; i++) sendTo(INIT, initCmds[i]);
      for(var j = 0; j < atkCmds.length; j++) sendTo(ATK, atkCmds[j]);
    }}
  }}
  if(id == INIT && msg.indexOf('PQCW_READY') == 0) {{
    sendAll('tm r');
  }}
  if(id == INIT && msg.indexOf('PQCW_START') == 0) {{
    var s = msg.split('seq=')[1].split(' ')[0];
    if(prrAt[s] !== undefined) {{
      sim.getRadioMedium().SUCCESS_RATIO_RX = prrAt[s];
    }}
    sendAll('tm b' + s);
  }}
  /* End snapshot once the responder has finished the same session too
     (it verifies the last message after the initiator is done), with a
     60 s fallback; immediately if the initiator failed. */
  if(id == 1 && msg.indexOf('PQCW_HS') == 0) {{
    var rs = msg.split('sid=')[1].split(' ')[0];
    respSids[rs] = 1;
    if(pendSeq != -1 && rs == pendSid) endSnapshot(pendSeq);
  }}
  if(id == INIT && msg.indexOf('PQCW_HS') == 0) {{
    var s2 = msg.split('seq=')[1].split(' ')[0];
    pendSeq = s2;
    pendSid = msg.split('sid=')[1].split(' ')[0];
    if(msg.indexOf('status=OK') < 0 || respSids[pendSid]) {{
      endSnapshot(s2);
    }} else {{
      GENERATE_MSG(60000, 'PQCW_FALLBACK ' + s2);
    }}
  }}
  if(msg.indexOf('PQCW_FALLBACK') == 0) {{
    endSnapshot(msg.split(' ')[1]);
  }}
  if(id == INIT && msg.indexOf('PQCW_DONE_ALL') == 0) {{
    allDone = true;
  }}
  if(msg.indexOf('PQCW_TM') == 0 && msg.indexOf('tag=e' + lastSeq + ' ') > 0) {{
    endTags[id] = 1;
  }}
  if(allDone && !tailSent) {{
    var n = 0;
    for(var k in endTags) n++;
    if(n >= N) {{
      if({tail_ms} > 0) {{
        /* tail window (Phase 4.7b leak check): idle, then tag z on every node */
        tailSent = true;
        GENERATE_MSG({tail_ms}, 'PQCW_TAIL');
      }} else {{
        log.testOK();
      }}
    }}
  }}
  if(tailSent && msg.indexOf('PQCW_TAIL') == 0) {{
    sendAll('tm z');
  }}
  if(tailSent && msg.indexOf('PQCW_TM') == 0 && msg.indexOf('tag=z ') > 0) {{
    tailTags++;
    if(tailTags == N) {{
      /* 2 s grace: the last node prints its probe lines after PQCW_TM */
      GENERATE_MSG(2000, 'PQCW_END');
    }}
  }}
  if(tailSent && msg.indexOf('PQCW_END') == 0) {{
    log.testOK();
  }}
  YIELD();
}}
"""


def js_list(items):
    return "[" + ", ".join('"%s"' % x.replace('"', '') for x in items) + "]"


def rx_ratio(link_prr, spacing):
    ratio = (spacing / R_TX) ** 2
    if link_prr >= 1.0:
        return 1.0
    return max(0.0, 1.0 - (1.0 - link_prr) / ratio)


def build(a):
    nodes = a.hops + 1
    motes = []
    for i in range(1, nodes + 1):
        motes.append(f"""      <mote>
        <interface_config>
          org.contikios.cooja.interfaces.Position
          <pos x="{(i - 1) * a.spacing:.1f}" y="0.0" />
        </interface_config>
        <interface_config>
          org.contikios.cooja.contikimote.interfaces.ContikiMoteID
          <id>{i}</id>
        </interface_config>
      </mote>""")
    ifaces = "\n".join(f"      <moteinterface>{x}</moteinterface>" for x in INTERFACES)
    init_cmds = ["init", f"stab {a.stab}"] + list(a.init_cmd or [])
    atk_cmds = list(a.atk_cmd or [])
    # The adversary is the forwarder next to the initiator (needs hops >= 2).
    atk_node = nodes - 1 if atk_cmds else 0
    prr_map = {}
    for item in (a.prr_schedule or "").split(","):
        if item:
            seq, prr = item.split(":")
            prr_map[int(seq)] = round(rx_ratio(float(prr), a.spacing), 6)
    prr_js = "{" + ", ".join('"%d": %s' % (k, v) for k, v in sorted(prr_map.items())) + "}"
    script = SCRIPT.format(timeout_ms=a.timeout_s * 1000, nodes=nodes, atk_node=atk_node,
                           prr_map=prr_js, log_all="true" if a.log_all else "false",
                           init_cmds=js_list(init_cmds), atk_cmds=js_list(atk_cmds),
                           all_cmds=js_list(a.all_cmd or []), tail_ms=a.tail_s * 1000)
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<simconf version="2022112801">
  <simulation>
    <title>pqc-wsn {escape(a.title)}</title>
    <randomseed>generated</randomseed>
    <motedelay_us>1000000</motedelay_us>
    <radiomedium>
      org.contikios.cooja.radiomediums.UDGM
      <transmitting_range>{R_TX}</transmitting_range>
      <interference_range>{R_INT}</interference_range>
      <success_ratio_tx>1.0</success_ratio_tx>
      <success_ratio_rx>{rx_ratio(a.link_prr, a.spacing):.6f}</success_ratio_rx>
    </radiomedium>
    <events>
      <logoutput>40000</logoutput>
    </events>
    <motetype>
      org.contikios.cooja.contikimote.ContikiMoteType
      <description>pqc-node</description>
      <source>{escape(os.path.join(a.run_dir, "pqc-node.c"))}</source>
      <commands>$(MAKE) -f fw.mk</commands>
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


# --------------------------------------------------------------------------
# Experiment F: 20-node RPL mesh with background traffic and re-keying storm
# --------------------------------------------------------------------------
# Fixed layout (190 m x 120 m, node 1 = root at the left edge, minimum
# spacing 22 m). Hop depth with 45 m links: 1:4, 2:3, 3:4, 4:4, 5:4 nodes,
# i.e. 12 of 19 sensors are 3-5 hops from the root.
MESH20 = [(0.0, 60.0), (27.5, 44.3), (8.4, 25.2), (125.4, 25.9), (146.8, 87.8),
          (2.8, 104.0), (90.0, 2.7), (73.5, 44.5), (106.3, 69.9), (168.6, 94.9),
          (68.1, 18.1), (109.8, 112.7), (115.8, 47.9), (184.2, 73.9), (180.4, 44.5),
          (29.8, 115.9), (158.9, 25.2), (37.0, 70.2), (152.4, 59.8), (62.1, 77.7)]

# Timeline: join -> all sensors READY (or join_max_s) -> tm w -> warm-up with
# background traffic only -> tm s + "go <window>" (each sensor starts its
# handshake at a uniform random offset within the window) -> every sensor
# reports DONE_ALL (or storm_max_s) -> tm x -> cool-down -> tm z -> end.
MESH_SCRIPT = """TIMEOUT({timeout_ms});
var N = {nodes};
var sensorCmds = {sensor_cmds};
var rootCmds = {root_cmds};
var booted = 0, ready = 0, done = 0, phase = 0, tmCount = 0;
var readySet = {{}}, doneSet = {{}};
function sendAll(cmd) {{
  var motes = sim.getMotes();
  for(var i = 0; i < motes.length; i++) {{
    motes[i].getInterfaces().getSerialPort().writeString(cmd + "\\n");
  }}
}}
function sendTo(nid, cmd) {{
  sim.getMoteWithID(nid).getInterfaces().getSerialPort().writeString(cmd + "\\n");
}}
function toPhase(p, tag) {{
  phase = p;
  tmCount = 0;
  log.log(time + ':0:PQCW_PHASE p=' + p + ' tag=' + tag + ' ready=' + ready + ' done=' + done + '\\n');
  sendAll('tm ' + tag);
}}
GENERATE_MSG({join_max_ms}, 'PQCW_JOINMAX');
while(true) {{
  if({log_all} || msg.indexOf('PQCW_') == 0) {{
    log.log(time + ':' + id + ':' + msg + '\\n');
  }}
  if(msg.indexOf('PQCW_BOOT') == 0) {{
    booted++;
    if(booted == N) {{
      for(var i = 2; i <= N; i++) {{
        for(var j = 0; j < sensorCmds.length; j++) sendTo(i, sensorCmds[j]);
      }}
      for(var k = 0; k < rootCmds.length; k++) sendTo(1, rootCmds[k]);
    }}
  }}
  if(msg.indexOf('PQCW_READY') == 0 && !readySet[id]) {{
    readySet[id] = 1;
    ready++;
  }}
  if(phase == 0 && (ready == N - 1 || msg.indexOf('PQCW_JOINMAX') == 0)) {{
    toPhase(1, 'w');
    GENERATE_MSG({warm_ms}, 'PQCW_WARM');
  }}
  if(phase == 1 && msg.indexOf('PQCW_WARM') == 0) {{
    toPhase(2, 's');
    sendAll('go {window_s}');
    GENERATE_MSG({storm_max_ms}, 'PQCW_STORMMAX');
  }}
  if(msg.indexOf('PQCW_DONE_ALL') == 0 && !doneSet[id]) {{
    doneSet[id] = 1;
    done++;
  }}
  if(phase == 2 && (done == N - 1 || msg.indexOf('PQCW_STORMMAX') == 0)) {{
    /* Let the responder finish the last sessions before the snapshot. */
    phase = 3;
    GENERATE_MSG(10000, 'PQCW_STORMEND');
  }}
  if(phase == 3 && msg.indexOf('PQCW_STORMEND') == 0) {{
    toPhase(4, 'x');
    GENERATE_MSG({cool_ms}, 'PQCW_COOL');
  }}
  if(phase == 4 && msg.indexOf('PQCW_COOL') == 0) {{
    toPhase(5, 'z');
  }}
  if(phase == 5 && msg.indexOf('PQCW_TM') == 0 && msg.indexOf('tag=z ') > 0) {{
    tmCount++;
    if(tmCount == N) {{
      if({end_grace_ms} > 0) {{
        /* grace: the last node prints its probe lines after PQCW_TM */
        GENERATE_MSG({end_grace_ms}, 'PQCW_END');
      }} else {{
        log.testOK();
      }}
    }}
  }}
  if(phase == 5 && msg.indexOf('PQCW_END') == 0) {{
    log.testOK();
  }}
  YIELD();
}}
"""


def build_mesh(a):
    n = len(MESH20)
    motes = []
    for i, (x, y) in enumerate(MESH20, 1):
        motes.append(f"""      <mote>
        <interface_config>
          org.contikios.cooja.interfaces.Position
          <pos x="{x:.1f}" y="{y:.1f}" />
        </interface_config>
        <interface_config>
          org.contikios.cooja.contikimote.interfaces.ContikiMoteID
          <id>{i}</id>
        </interface_config>
      </mote>""")
    ifaces = "\n".join(f"      <moteinterface>{x}</moteinterface>" for x in INTERFACES)
    sensor_cmds = ["init", f"stab {a.stab}", "hold", "rtx", f"restart {a.mesh_restarts}",
                   f"bg {a.bg_period}"] + list(a.all_cmd or [])
    root_cmds = [f"rl {a.mesh_rl}"] + list(a.all_cmd or [])
    script = MESH_SCRIPT.format(
        timeout_ms=a.timeout_s * 1000, nodes=n, sensor_cmds=js_list(sensor_cmds),
        root_cmds=js_list(root_cmds), join_max_ms=a.join_max_s * 1000,
        warm_ms=a.warm_s * 1000, window_s=a.window_s, storm_max_ms=a.storm_max_s * 1000,
        cool_ms=a.cool_s * 1000, log_all="true" if a.log_all else "false",
        end_grace_ms=a.end_grace_s * 1000)
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<simconf version="2022112801">
  <simulation>
    <title>pqc-wsn {escape(a.title)}</title>
    <randomseed>generated</randomseed>
    <motedelay_us>1000000</motedelay_us>
    <radiomedium>
      org.contikios.cooja.radiomediums.UDGM
      <transmitting_range>{R_TX}</transmitting_range>
      <interference_range>{R_INT}</interference_range>
      <success_ratio_tx>1.0</success_ratio_tx>
      <success_ratio_rx>{a.mesh_rx:.6f}</success_ratio_rx>
    </radiomedium>
    <events>
      <logoutput>40000</logoutput>
    </events>
    <motetype>
      org.contikios.cooja.contikimote.ContikiMoteType
      <description>pqc-node</description>
      <source>{escape(os.path.join(a.run_dir, "pqc-node.c"))}</source>
      <commands>$(MAKE) -f fw.mk</commands>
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
    p.add_argument("--firmware", required=True, help="prebuilt pqc-node .cooja library")
    p.add_argument("--hops", type=int, default=3)
    p.add_argument("--spacing", type=float, default=40.0)
    p.add_argument("--link-prr", type=float, default=1.0, help="per-link reception success")
    p.add_argument("--stab", type=int, default=30, help="stabilisation delay (s)")
    p.add_argument("--init-cmd", action="append", help="extra serial command for the initiator")
    p.add_argument("--atk-cmd", action="append", help="serial command for the adversary node")
    p.add_argument("--all-cmd", action="append",
                   help="serial command for every node, sent first (e.g. guard 1, adm 1)")
    p.add_argument("--prr-schedule", help="per-link PRR from handshake seq on, e.g. 0:1.0,5:0.9")
    p.add_argument("--timeout-s", type=int, default=1800)
    p.add_argument("--log-all", action="store_true",
                   help="log every mote output line (diagnosis runs), not only PQCW_*")
    p.add_argument("--title", default="run")
    p.add_argument("--mesh", action="store_true", help="20-node mesh scenario (Experiment F)")
    p.add_argument("--mesh-rx", type=float, default=0.90, help="mesh: UDGM SUCCESS_RATIO_RX")
    p.add_argument("--bg-period", type=int, default=15, help="mesh: background period (s)")
    p.add_argument("--mesh-restarts", type=int, default=3)
    p.add_argument("--mesh-rl", type=int, default=32, help="mesh: responder INITs per 60 s")
    p.add_argument("--join-max-s", type=int, default=600)
    p.add_argument("--warm-s", type=int, default=180)
    p.add_argument("--window-s", type=int, default=30)
    p.add_argument("--storm-max-s", type=int, default=600)
    p.add_argument("--cool-s", type=int, default=180)
    p.add_argument("--end-grace-s", type=int, default=0,
                   help="mesh: wait this long after the last tag z before ending (0: none)")
    p.add_argument("--tail-s", type=int, default=0,
                   help="chain: idle tail after the last end tag, then tag z (0: none)")
    p.add_argument("-o", "--output", required=True)
    a = p.parse_args()
    a.run_dir = os.path.abspath(os.path.dirname(a.output) or ".")
    with open(os.path.join(a.run_dir, "pqc-node.c"), "w", encoding="utf-8") as f:
        f.write("/* placeholder: firmware is prebuilt from %s */\n" % NODE_SRC)
    with open(os.path.join(a.run_dir, "fw.mk"), "w", encoding="utf-8") as f:
        f.write("BUILD_DIR_BOARD = build/cooja\nall:\n\tmkdir -p build/cooja && cp %s $(LIBNAME)\n"
                % os.path.abspath(a.firmware))
    with open(a.output, "w", encoding="utf-8") as f:
        f.write(build_mesh(a) if a.mesh else build(a))


if __name__ == "__main__":
    main()
