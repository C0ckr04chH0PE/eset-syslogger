# tests/vm: the container the test machines run in (tests/vm/run.sh builds and starts it): QEMU with KVM, the SeaBIOS
# and OVMF firmware (OVMF also with the Microsoft keys enrolled, for Secure Boot), and what a run needs around the
# machines: bridges and a resolver for their network, the answers volume of the installer, SSH into the appliances,
# the test sender, a port scanner
FROM debian:trixie
RUN apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
      qemu-system-x86 qemu-utils ovmf seabios iproute2 nftables dnsmasq-base socat xorriso openssh-client \
      python3 nmap jq ca-certificates procps \
 && rm -rf /var/lib/apt/lists/* && mkdir -p /w /out /iso /pkg
