#!/bin/sh
# Open /dev/kvm to every user of a GitHub runner; without it the VMs are many times slower.
# It takes a udev rule: installing QEMU makes udev reset the permissions a moment later.
set -eu
[ -e /dev/kvm ] || { echo "no /dev/kvm on this machine"; exit 0; }
echo 'KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"' |
	sudo tee /etc/udev/rules.d/99-kvm4all.rules >/dev/null
sudo udevadm control --reload-rules
sudo udevadm trigger --name-match=kvm
sudo udevadm settle
ls -l /dev/kvm
