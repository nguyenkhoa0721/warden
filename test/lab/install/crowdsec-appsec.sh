#!/bin/sh
# AppSec through internal/agent/appsec inside a copy of the shipped agent unit,
# so that cscli and crowdsec run under its sandbox and limits.
#   sh crowdsec-appsec.sh BUILD_DIR      (BUILD_DIR/appsec.test is the lab test)
build=$1
install -m 755 "$build/appsec.test" /usr/local/lib/warden-test/appsec.test
unit=/etc/systemd/system/wt-appsec.service
# The unit as installed, running the test instead of the agent.
sed -E '/^\[Install\]/,$d; /^(Type|WatchdogSec|ExecStart|ExecStartPre|Restart|RestartSec|OnFailure|Conflicts|StartLimit[A-Za-z]*|EnvironmentFile|Wants|After)=/d' \
	/etc/systemd/system/warden-agent.service >$unit
cat >>$unit <<'END'
Type=oneshot
Environment=WARDEN_LAB_APPSEC_KEY_FILE=/etc/warden/crowdsec-bouncer.key
ExecStart=/usr/local/lib/warden-test/appsec.test -test.v -test.run TestLabCrowdSec
ExecStartPost=-/bin/sh -c "echo memory peak of the unit: $$(cat /sys/fs/cgroup/system.slice/wt-appsec.service/memory.peak) bytes"
END
systemctl daemon-reload
systemctl reset-failed wt-appsec 2>/dev/null
since=$(date '+%Y-%m-%d %H:%M:%S')
systemctl start wt-appsec
rc=$?
journalctl -u wt-appsec --since "$since" -o cat --no-pager | tail -n 30
rm -f $unit
systemctl daemon-reload
exit $rc
