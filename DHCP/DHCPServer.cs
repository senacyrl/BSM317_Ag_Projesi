using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace DhcpModule
{
    internal class LeaseEntry
    {
        public string MacAddress;
        public IPAddress IpAddress;
        public DateTime ExpiresUtc;
        public string State; // OFFERED, BOUND, RELEASED
    }

    internal class DhcpPacket
    {
        public byte Op;
        public byte Htype;
        public byte Hlen;
        public byte Hops;
        public uint Xid;
        public ushort Secs;
        public ushort Flags;
        public byte[] Ciaddr;
        public byte[] Yiaddr;
        public byte[] Siaddr;
        public byte[] Giaddr;
        public byte[] Chaddr;
        public byte MessageType; // 1=DISCOVER, 2=OFFER, 3=REQUEST, 5=ACK, 7=RELEASE
        public uint LeaseTime;
        public IPAddress SubnetMask;
        public IPAddress Router;
        public IPAddress ServerIdentifier;
        public IPAddress RequestedIp;

        public DhcpPacket()
        {
            Ciaddr = new byte[4];
            Yiaddr = new byte[4];
            Siaddr = new byte[4];
            Giaddr = new byte[4];
            Chaddr = new byte[16];
        }

        public string GetMacString()
        {
            return string.Format(
                "{0:X2}:{1:X2}:{2:X2}:{3:X2}:{4:X2}:{5:X2}",
                Chaddr[0], Chaddr[1], Chaddr[2], Chaddr[3], Chaddr[4], Chaddr[5]);
        }

        public static void SetMacBytes(byte[] chaddr, string mac)
        {
            string cleaned = mac.Replace(":", "").Replace("-", "").Trim();
            if (cleaned.Length != 12) return;
            for (int i = 0; i < 6; i++)
            {
                chaddr[i] = byte.Parse(cleaned.Substring(i * 2, 2), NumberStyles.HexNumber);
            }
        }

        public byte[] ToBytes()
        {
            byte[] data = new byte[300];
            data[0] = Op;
            data[1] = Htype;
            data[2] = Hlen;
            data[3] = Hops;

            Buffer.BlockCopy(BitConverter.GetBytes(IPAddress.HostToNetworkOrder((int)Xid)), 0, data, 4, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(IPAddress.HostToNetworkOrder((short)Secs)), 0, data, 8, 2);
            Buffer.BlockCopy(BitConverter.GetBytes(IPAddress.HostToNetworkOrder((short)Flags)), 0, data, 10, 2);

            Buffer.BlockCopy(Ciaddr, 0, data, 12, 4);
            Buffer.BlockCopy(Yiaddr, 0, data, 16, 4);
            Buffer.BlockCopy(Siaddr, 0, data, 20, 4);
            Buffer.BlockCopy(Giaddr, 0, data, 24, 4);
            Buffer.BlockCopy(Chaddr, 0, data, 28, 16);

            // Magic cookie (RFC 2131): 99.130.83.99
            int idx = 236;
            data[idx++] = 99;
            data[idx++] = 130;
            data[idx++] = 83;
            data[idx++] = 99;

            // Option 53: DHCP Message Type
            data[idx++] = 53;
            data[idx++] = 1;
            data[idx++] = MessageType;

            if (SubnetMask != null)
            {
                data[idx++] = 1;
                data[idx++] = 4;
                Buffer.BlockCopy(SubnetMask.GetAddressBytes(), 0, data, idx, 4);
                idx += 4;
            }

            if (Router != null)
            {
                data[idx++] = 3;
                data[idx++] = 4;
                Buffer.BlockCopy(Router.GetAddressBytes(), 0, data, idx, 4);
                idx += 4;
            }

            if (LeaseTime > 0)
            {
                data[idx++] = 51;
                data[idx++] = 4;
                byte[] lt = BitConverter.GetBytes(IPAddress.HostToNetworkOrder((int)LeaseTime));
                Buffer.BlockCopy(lt, 0, data, idx, 4);
                idx += 4;
            }

            if (ServerIdentifier != null)
            {
                data[idx++] = 54;
                data[idx++] = 4;
                Buffer.BlockCopy(ServerIdentifier.GetAddressBytes(), 0, data, idx, 4);
                idx += 4;
            }

            if (RequestedIp != null)
            {
                data[idx++] = 50;
                data[idx++] = 4;
                Buffer.BlockCopy(RequestedIp.GetAddressBytes(), 0, data, idx, 4);
                idx += 4;
            }

            // Option 255: End
            data[idx++] = 255;

            byte[] result = new byte[idx];
            Buffer.BlockCopy(data, 0, result, 0, idx);
            return result;
        }

        public static DhcpPacket FromBytes(byte[] data, int length)
        {
            if (length < 240) return null;
            DhcpPacket pkt = new DhcpPacket();
            pkt.Op = data[0];
            pkt.Htype = data[1];
            pkt.Hlen = data[2];
            pkt.Hops = data[3];

            pkt.Xid = (uint)IPAddress.NetworkToHostOrder(BitConverter.ToInt32(data, 4));
            pkt.Secs = (ushort)IPAddress.NetworkToHostOrder(BitConverter.ToInt16(data, 8));
            pkt.Flags = (ushort)IPAddress.NetworkToHostOrder(BitConverter.ToInt16(data, 10));

            Buffer.BlockCopy(data, 12, pkt.Ciaddr, 0, 4);
            Buffer.BlockCopy(data, 16, pkt.Yiaddr, 0, 4);
            Buffer.BlockCopy(data, 20, pkt.Siaddr, 0, 4);
            Buffer.BlockCopy(data, 24, pkt.Giaddr, 0, 4);
            Buffer.BlockCopy(data, 28, pkt.Chaddr, 0, 16);

            int idx = 240;
            while (idx < length)
            {
                byte code = data[idx++];
                if (code == 255) break;
                if (code == 0) continue;
                if (idx >= length) break;
                byte optLen = data[idx++];
                if (idx + optLen > length) break;

                if (code == 53 && optLen == 1)
                {
                    pkt.MessageType = data[idx];
                }
                else if (code == 50 && optLen == 4)
                {
                    byte[] ipBytes = new byte[4];
                    Buffer.BlockCopy(data, idx, ipBytes, 0, 4);
                    pkt.RequestedIp = new IPAddress(ipBytes);
                }
                else if (code == 51 && optLen == 4)
                {
                    pkt.LeaseTime = (uint)IPAddress.NetworkToHostOrder(BitConverter.ToInt32(data, idx));
                }
                else if (code == 54 && optLen == 4)
                {
                    byte[] ipBytes = new byte[4];
                    Buffer.BlockCopy(data, idx, ipBytes, 0, 4);
                    pkt.ServerIdentifier = new IPAddress(ipBytes);
                }
                idx += optLen;
            }
            return pkt;
        }
    }

    internal class DHCPServerProgram
    {
        private static readonly object SyncRoot = new object();
        private static IPAddress serverIp = IPAddress.Parse("127.0.0.2");
        private static IPAddress subnetMask = IPAddress.Parse("255.255.255.0");
        private static IPAddress gateway = IPAddress.Parse("127.0.0.1");
        private static IPAddress poolStart = IPAddress.Parse("127.0.0.100");
        private static IPAddress poolEnd = IPAddress.Parse("127.0.0.150");
        private static int leaseSeconds = 3600;
        private static int udpPort = 67;

        private static readonly Dictionary<string, LeaseEntry> leasesByMac = new Dictionary<string, LeaseEntry>();
        private static volatile bool running = true;

        private static void Main(string[] args)
        {
            string confPath = "DHCPServer.conf";
            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] == "-c" && i + 1 < args.Length)
                {
                    confPath = args[i + 1];
                    i++;
                }
                else
                {
                    IPAddress parsed;
                    if (IPAddress.TryParse(args[i], out parsed))
                        serverIp = parsed;
                }
            }

            LoadConfig(confPath);

            Console.WriteLine("DHCP listening on UDP : {0} (Pool: {1} - {2})", udpPort, poolStart, poolEnd);

            UdpClient listener = null;
            try
            {
                IPEndPoint localEp = new IPEndPoint(IPAddress.Any, udpPort);
                listener = new UdpClient(AddressFamily.InterNetwork);
                listener.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                listener.Client.Bind(localEp);

                Thread rxThread = new Thread(delegate() { ReceiveLoop(listener); });
                rxThread.IsBackground = true;
                rxThread.Start();

                CommandLoop();
            }
            catch (SocketException ex)
            {
                Console.WriteLine("UDP bind hatasi (Port {0} yetki/cakisma): {1}", udpPort, ex.Message);
            }
            finally
            {
                running = false;
                if (listener != null) listener.Close();
            }
        }

        private static void LoadConfig(string path)
        {
            if (!File.Exists(path)) return;
            string[] lines = File.ReadAllLines(path);
            foreach (string raw in lines)
            {
                string line = raw.Trim();
                if (line.Length == 0 || line.StartsWith("#") || line.StartsWith(";")) continue;
                int eq = line.IndexOf('=');
                if (eq <= 0) continue;
                string key = line.Substring(0, eq).Trim().ToLowerInvariant();
                string val = line.Substring(eq + 1).Trim();

                IPAddress ip;
                int num;
                if (key == "ip" && IPAddress.TryParse(val, out ip)) serverIp = ip;
                else if (key == "subnet_mask" && IPAddress.TryParse(val, out ip)) subnetMask = ip;
                else if (key == "gateway" && IPAddress.TryParse(val, out ip)) gateway = ip;
                else if (key == "pool_start" && IPAddress.TryParse(val, out ip)) poolStart = ip;
                else if (key == "pool_end" && IPAddress.TryParse(val, out ip)) poolEnd = ip;
                else if (key == "lease_seconds" && int.TryParse(val, out num) && num > 0) leaseSeconds = num;
                else if (key == "udp_port" && int.TryParse(val, out num) && num > 0) udpPort = num;
            }
        }

        private static void ReceiveLoop(UdpClient listener)
        {
            while (running)
            {
                try
                {
                    IPEndPoint remoteEp = new IPEndPoint(IPAddress.Any, 0);
                    byte[] data = listener.Receive(ref remoteEp);
                    DhcpPacket req = DhcpPacket.FromBytes(data, data.Length);
                    if (req == null) continue;

                    HandlePacket(listener, req, remoteEp);
                }
                catch (SocketException)
                {
                    if (!running) break;
                }
                catch (Exception ex)
                {
                    Console.WriteLine("Paket isleme hatasi: {0}", ex.Message);
                }
            }
        }

        private static void HandlePacket(UdpClient listener, DhcpPacket req, IPEndPoint remoteEp)
        {
            string mac = req.GetMacString();
            DateTime now = DateTime.UtcNow;

            lock (SyncRoot)
            {
                PurgeExpiredLeases(now);

                if (req.MessageType == 1) // DISCOVER
                {
                    IPAddress offeredIp = AllocateIpForMac(mac, req.RequestedIp, now);
                    if (offeredIp == null)
                    {
                        Console.WriteLine("DHCPDISCOVER from {0} -> NO FREE IP", mac);
                        return;
                    }

                    LeaseEntry entry = GetOrCreateEntry(mac);
                    entry.IpAddress = offeredIp;
                    entry.ExpiresUtc = now.AddSeconds(60);
                    entry.State = "OFFERED";

                    DhcpPacket offer = BuildReply(req, 2, offeredIp, (uint)leaseSeconds);
                    SendReply(listener, offer, remoteEp);
                    Console.WriteLine("DHCPDISCOVER from {0} -> DHCPOFFER {1}", mac, offeredIp);
                }
                else if (req.MessageType == 3) // REQUEST
                {
                    IPAddress targetIp = req.RequestedIp;
                    if (targetIp == null)
                    {
                        byte[] ci = req.Ciaddr;
                        if (!(ci[0] == 0 && ci[1] == 0 && ci[2] == 0 && ci[3] == 0))
                            targetIp = new IPAddress(ci);
                    }

                    LeaseEntry existing;
                    bool hasExisting = leasesByMac.TryGetValue(mac, out existing);
                    if (targetIp == null && hasExisting) targetIp = existing.IpAddress;

                    if (targetIp == null || !IsIpInPool(targetIp) || IsIpUsedByOtherMac(targetIp, mac))
                    {
                        Console.WriteLine("DHCPREQUEST from {0} -> REJECTED ({1})", mac, targetIp);
                        return;
                    }

                    LeaseEntry entry = GetOrCreateEntry(mac);
                    entry.IpAddress = targetIp;
                    entry.ExpiresUtc = now.AddSeconds(leaseSeconds);
                    entry.State = "BOUND";

                    DhcpPacket ack = BuildReply(req, 5, targetIp, (uint)leaseSeconds);
                    SendReply(listener, ack, remoteEp);
                    Console.WriteLine("DHCPREQUEST from {0} -> DHCPACK {1} ({2}s)", mac, targetIp, leaseSeconds);
                }
                else if (req.MessageType == 7) // RELEASE
                {
                    LeaseEntry entry;
                    if (leasesByMac.TryGetValue(mac, out entry))
                    {
                        IPAddress releasedIp = entry.IpAddress;
                        entry.State = "RELEASED";
                        entry.ExpiresUtc = now;
                        Console.WriteLine("DHCPRELEASE from {0} -> Released {1}", mac, releasedIp);
                    }
                }
            }
        }

        private static DhcpPacket BuildReply(DhcpPacket req, byte msgType, IPAddress yiaddr, uint lease)
        {
            DhcpPacket reply = new DhcpPacket();
            reply.Op = 2; // BOOTREPLY
            reply.Htype = 1;
            reply.Hlen = 6;
            reply.Xid = req.Xid;
            reply.Flags = req.Flags;
            Buffer.BlockCopy(req.Chaddr, 0, reply.Chaddr, 0, 16);
            Buffer.BlockCopy(yiaddr.GetAddressBytes(), 0, reply.Yiaddr, 0, 4);
            Buffer.BlockCopy(serverIp.GetAddressBytes(), 0, reply.Siaddr, 0, 4);

            reply.MessageType = msgType;
            reply.LeaseTime = lease;
            reply.SubnetMask = subnetMask;
            reply.Router = gateway;
            reply.ServerIdentifier = serverIp;
            return reply;
        }

        private static void SendReply(UdpClient listener, DhcpPacket reply, IPEndPoint remoteEp)
        {
            byte[] bytes = reply.ToBytes();
            int targetPort = remoteEp.Port > 0 ? remoteEp.Port : 68;
            IPEndPoint dest = new IPEndPoint(remoteEp.Address, targetPort);
            listener.Send(bytes, bytes.Length, dest);
        }

        private static LeaseEntry GetOrCreateEntry(string mac)
        {
            LeaseEntry entry;
            if (!leasesByMac.TryGetValue(mac, out entry))
            {
                entry = new LeaseEntry { MacAddress = mac };
                leasesByMac[mac] = entry;
            }
            return entry;
        }

        private static void PurgeExpiredLeases(DateTime now)
        {
            List<string> toRemove = new List<string>();
            foreach (KeyValuePair<string, LeaseEntry> kv in leasesByMac)
            {
                if (kv.Value.State != "RELEASED" && kv.Value.ExpiresUtc <= now)
                {
                    toRemove.Add(kv.Key);
                }
            }
            foreach (string key in toRemove)
            {
                leasesByMac.Remove(key);
            }
        }

        private static IPAddress AllocateIpForMac(string mac, IPAddress preferred, DateTime now)
        {
            LeaseEntry existing;
            if (leasesByMac.TryGetValue(mac, out existing) && existing.State != "RELEASED" && existing.ExpiresUtc > now)
            {
                return existing.IpAddress;
            }

            if (preferred != null && IsIpInPool(preferred) && !IsIpUsedByOtherMac(preferred, mac))
            {
                return preferred;
            }

            uint start = IpToUint(poolStart);
            uint end = IpToUint(poolEnd);
            for (uint u = start; u <= end; u++)
            {
                IPAddress candidate = UintToIp(u);
                if (!IsIpUsedByOtherMac(candidate, mac))
                {
                    return candidate;
                }
            }
            return null;
        }

        private static bool IsIpInPool(IPAddress ip)
        {
            uint u = IpToUint(ip);
            return u >= IpToUint(poolStart) && u <= IpToUint(poolEnd);
        }

        private static bool IsIpUsedByOtherMac(IPAddress ip, string mac)
        {
            DateTime now = DateTime.UtcNow;
            foreach (KeyValuePair<string, LeaseEntry> kv in leasesByMac)
            {
                if (kv.Key == mac) continue;
                if (kv.Value.State != "RELEASED" && kv.Value.ExpiresUtc > now && kv.Value.IpAddress.Equals(ip))
                {
                    return true;
                }
            }
            return false;
        }

        private static uint IpToUint(IPAddress ip)
        {
            byte[] b = ip.GetAddressBytes();
            return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        }

        private static IPAddress UintToIp(uint val)
        {
            return new IPAddress(new byte[]
            {
                (byte)((val >> 24) & 0xFF),
                (byte)((val >> 16) & 0xFF),
                (byte)((val >> 8) & 0xFF),
                (byte)(val & 0xFF)
            });
        }

        private static void CommandLoop()
        {
            while (running)
            {
                Console.Write(">");
                string line = Console.ReadLine();
                if (line == null) break;
                string cmd = line.Trim();
                if (cmd.Length == 0) continue;

                string lower = cmd.ToLowerInvariant();
                if (lower == "show ip")
                {
                    Console.WriteLine(serverIp);
                }
                else if (lower.StartsWith("echo "))
                {
                    Console.WriteLine(cmd.Substring(5));
                }
                else if (lower == "show leases")
                {
                    lock (SyncRoot)
                    {
                        PurgeExpiredLeases(DateTime.UtcNow);
                        foreach (KeyValuePair<string, LeaseEntry> kv in leasesByMac)
                        {
                            if (kv.Value.State == "RELEASED") continue;
                            Console.WriteLine("{0} -> {1} (UTC exp: {2:HH:mm:ss})",
                                kv.Value.MacAddress, kv.Value.IpAddress, kv.Value.ExpiresUtc);
                        }
                    }
                }
                else if (lower == "exit" || lower == "quit")
                {
                    running = false;
                    break;
                }
                else
                {
                    Console.WriteLine("Bilinmeyen komut.");
                }
            }
        }
    }
}
