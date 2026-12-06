package ru.deem.picosstp;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;

/** IPCP (RFC 1332) with the DNS server options of RFC 1877. */
class Ipcp extends Negotiation {
    static final int IP_ADDRESS = 3;
    static final int PRIMARY_DNS = 129;
    static final int SECONDARY_DNS = 131;

    interface Events {
        void ipcpOpened() throws Failure;
    }

    private final Events events;
    private byte[] address = new byte[4];
    private byte[] primaryDns = new byte[4];
    private byte[] secondaryDns = new byte[4];

    Ipcp(Output output, Events events) {
        super(Ppp.IPCP, "IPCP", output);
        this.events = events;
    }

    Inet4Address address() {
        return inet(address);
    }

    List<Inet4Address> dnsServers() {
        List<Inet4Address> servers = new ArrayList<>();
        for (byte[] dns : new byte[][]{primaryDns, secondaryDns}) {
            if (dns != null && !isZero(dns)) {
                servers.add(inet(dns));
            }
        }
        return servers;
    }

    @Override
    List<Ppp.Option> requestOptions() {
        List<Ppp.Option> options = new ArrayList<>();
        options.add(new Ppp.Option(IP_ADDRESS, address));
        if (primaryDns != null) {
            options.add(new Ppp.Option(PRIMARY_DNS, primaryDns));
        }
        if (secondaryDns != null) {
            options.add(new Ppp.Option(SECONDARY_DNS, secondaryDns));
        }
        return options;
    }

    @Override
    Verdict check(Ppp.Option option) {
        return option.type == IP_ADDRESS && option.value.length == 4 ? Verdict.ACK : Verdict.REJECT;
    }

    @Override
    void nak(Ppp.Option option) throws Failure {
        if (option.value.length != 4) {
            return;
        }
        boolean usable = usable(option.value);
        if (option.type == IP_ADDRESS) {
            if (!usable) {
                throw new Failure("server offered an unusable IPv4 address");
            }
            address = option.value;
        } else if (option.type == PRIMARY_DNS && primaryDns != null) {
            primaryDns = usable ? option.value : null;
        } else if (option.type == SECONDARY_DNS && secondaryDns != null) {
            secondaryDns = usable ? option.value : null;
        }
    }

    @Override
    void reject(Ppp.Option option) throws Failure {
        if (option.type == IP_ADDRESS) {
            throw new Failure("server refused to assign an IPv4 address");
        } else if (option.type == PRIMARY_DNS) {
            primaryDns = null;
        } else if (option.type == SECONDARY_DNS) {
            secondaryDns = null;
        }
    }

    @Override
    void opened() throws Failure {
        if (isZero(address)) {
            throw new Failure("server assigned no IPv4 address");
        }
        events.ipcpOpened();
    }

    /** A unicast address Android accepts for a VPN interface or DNS server. */
    static boolean usable(byte[] value) {
        Inet4Address address = inet(value);
        return !address.isAnyLocalAddress() && !address.isLoopbackAddress() && !address.isMulticastAddress()
                && (value[0] & 0xff) < 240;
    }

    private static boolean isZero(byte[] value) {
        for (byte b : value) {
            if (b != 0) {
                return false;
            }
        }
        return true;
    }

    private static Inet4Address inet(byte[] value) {
        try {
            return (Inet4Address) InetAddress.getByAddress(value);
        } catch (UnknownHostException e) {
            throw new IllegalArgumentException(e);
        }
    }
}
