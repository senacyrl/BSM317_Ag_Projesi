using System;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace DhcpModule
{
    internal class DhcpClientPacket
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
        public byte MessageType;
        public uint LeaseTime;
        public IPAddress SubnetMask;
        public IPAddress Router;
        public IPAddress ServerIdentifier;
        public IPAddress RequestedIp;

        public DhcpClientPacket()
        {
            Ciaddr = new byte[4];
            Yiaddr = new byte[4];
            Siaddr = new byte[4];
            Giaddr = new byte[4];
            Chaddr = new byte[16];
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

            int idx = 236;
            data[idx++] = 99;
            data[idx++] = 130;
            data[idx++] = 83;
            data[idx++] = 99;

            data[idx++] = 53;
            data[idx++] = 1;
            data[idx++] = MessageType;

            if (RequestedIp != null)
            {
                data[idx++] = 50;
                data[idx++] = 4;
                Buffer.BlockCopy(RequestedIp.GetAddressBytes(), 0, data, idx, 4);
                idx += 4;
            }

            if (ServerIdentifier != null)
            {
                data[idx++] = 54;
                data[idx++] = 4;
                Buffer.BlockCopy(ServerIdentifier.GetAddressBytes(), 0, data, idx, 4);
                idx += 4;
            }

            data[idx++] = 255;

            byte[] result = new byte[idx];
            Buffer.BlockCopy(data, 0, result, 0, idx);
            return result;
        }

        public static DhcpClientPacket FromBytes(byte[] data, int length)
        {
            if (length < 240) return null;
            DhcpClientPacket pkt = new DhcpClientPacket();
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
                else if (code == 1 && optLen == 4)
                {
                    byte[] b = new byte[4];
                    Buffer.BlockCopy(data, idx, b, 0, 4);
                    pkt.SubnetMask = new IPAddress(b);
                }
                else if (code == 3 && optLen == 4)
                {
                    byte[] b = new byte[4];
                    Buffer.BlockCopy(data, idx, b, 0, 4);
                    pkt.Router = new IPAddress(b);
                }
                else if (code == 51 && optLen == 4)
                {
                    pkt.LeaseTime = (uint)IPAddress.NetworkToHostOrder(BitConverter.ToInt32(data, idx));
                }
                else if (code == 54 && optLen == 4)
                {
                    byte[] b = new byte[4];
                    Buffer.BlockCopy(data, idx, b, 0, 4);
                    pkt.ServerIdentifier = new IPAddress(b);
                }
                idx += optLen;
            }
            return pkt;
        }
    }

    internal class DynamicHostProgram
    {
        private static IPAddress currentIp = IPAddress.Parse("0.0.0.0");
        private static IPAddress subnetMask = IPAddress.Parse("0.0.0.0");
        private static IPAddress gateway = IPAddress.Parse("0.0.0.0");
        private static IPAddress serverIp = IPAddress.Parse("127.0.0.2");
        private static int serverPort = 67;
        private static byte[] macBytes = new byte[6];
        private static string macString;
        private static uint leaseTime;
        private static DateTime leaseExpiresUtc;

        private static void Main(string[] args)
        {
            Random rng = new Random();
            if (args.Length > 0 && IsValidMac(args[0]))
            {
                macString = NormalizeMac(args[0]);
                ParseMac(macString, macBytes);
            }
            else
            {
                rng.NextBytes(macBytes);
                macBytes[0] = (byte)((macBytes[0] & 0xFE) | 0x02); // locally administered
                macString = FormatMac(macBytes);
            }

            if (args.Length > 1)
            {
                IPAddress ip;
                if (IPAddress.TryParse(args[1], out ip)) serverIp = ip;
            }
            if (args.Length > 2)
            {
                int p;
                if (int.TryParse(args[2], out p) && p > 0) serverPort = p;
            }

            Console.WriteLine("MAC: {0} | DHCP Server: {1}:{2}", macString, serverIp, serverPort);

            while (true)
            {
                Console.Write(">");
                string line = Console.ReadLine();
                if (line == null) break;
                string cmd = line.Trim();
                if (cmd.Length == 0) continue;

                string lower = cmd.ToLowerInvariant();
                if (lower == "show ip")
                {
                    Console.WriteLine(currentIp);
                }
                else if (lower.StartsWith("echo "))
                {
                    Console.WriteLine(cmd.Substring(5));
                }
                else if (lower == "dhcp")
                {
                    DoDhcpDiscoverRequest(rng, null);
                }
                else if (lower == "dhcp renew")
                {
                    if (currentIp.Equals(IPAddress.Parse("0.0.0.0")))
                    {
                        Console.WriteLine("Aktif bir IP kirasi yok.");
                    }
                    else
                    {
                        DoDhcpRenew(rng);
                    }
                }
                else if (lower == "dhcp release")
                {
                    if (currentIp.Equals(IPAddress.Parse("0.0.0.0")))
                    {
                        Console.WriteLine("Birakilacak IP yok.");
                    }
                    else
                    {
                        DoDhcpRelease(rng);
                    }
                }
                else if (lower == "exit" || lower == "quit")
                {
                    break;
                }
                else
                {
                    Console.WriteLine("Bilinmeyen komut.");
                }
            }
        }

        private static void DoDhcpDiscoverRequest(Random rng, IPAddress requestedIp)
        {
            uint xid = (uint)rng.Next(1, int.MaxValue);
            UdpClient client = new UdpClient(AddressFamily.InterNetwork);
            client.Client.ReceiveTimeout = 3000;

            try
            {
                IPEndPoint serverEp = new IPEndPoint(serverIp, serverPort);

                DhcpClientPacket discover = new DhcpClientPacket();
                discover.Op = 1; // BOOTREQUEST
                discover.Htype = 1;
                discover.Hlen = 6;
                discover.Xid = xid;
                Buffer.BlockCopy(macBytes, 0, discover.Chaddr, 0, 6);
                discover.MessageType = 1; // DISCOVER
                discover.RequestedIp = requestedIp;

                byte[] discBytes = discover.ToBytes();
                client.Send(discBytes, discBytes.Length, serverEp);

                IPEndPoint fromEp = new IPEndPoint(IPAddress.Any, 0);
                byte[] offerBytes = client.Receive(ref fromEp);
                DhcpClientPacket offer = DhcpClientPacket.FromBytes(offerBytes, offerBytes.Length);
                if (offer == null || offer.MessageType != 2 || offer.Xid != xid)
                {
                    Console.WriteLine("Gecerli DHCPOFFER alinmadi.");
                    return;
                }

                IPAddress offeredIp = new IPAddress(offer.Yiaddr);
                IPAddress srvId = offer.ServerIdentifier != null ? offer.ServerIdentifier : serverIp;

                DhcpClientPacket request = new DhcpClientPacket();
                request.Op = 1;
                request.Htype = 1;
                request.Hlen = 6;
                request.Xid = xid;
                Buffer.BlockCopy(macBytes, 0, request.Chaddr, 0, 6);
                request.MessageType = 3; // REQUEST
                request.RequestedIp = offeredIp;
                request.ServerIdentifier = srvId;

                byte[] reqBytes = request.ToBytes();
                client.Send(reqBytes, reqBytes.Length, new IPEndPoint(srvId, serverPort));

                byte[] ackBytes = client.Receive(ref fromEp);
                DhcpClientPacket ack = DhcpClientPacket.FromBytes(ackBytes, ackBytes.Length);
                if (ack == null || ack.MessageType != 5 || ack.Xid != xid)
                {
                    Console.WriteLine("Gecerli DHCPACK alinmadi.");
                    return;
                }

                currentIp = new IPAddress(ack.Yiaddr);
                subnetMask = ack.SubnetMask != null ? ack.SubnetMask : IPAddress.Parse("255.255.255.0");
                gateway = ack.Router != null ? ack.Router : IPAddress.Parse("127.0.0.1");
                leaseTime = ack.LeaseTime > 0 ? ack.LeaseTime : 3600;
                leaseExpiresUtc = DateTime.UtcNow.AddSeconds(leaseTime);

                Console.WriteLine("Assigned IP: {0} / Mask: {1} / GW: {2}", currentIp, subnetMask, gateway);
            }
            catch (SocketException ex)
            {
                Console.WriteLine("DHCP zaman asimi/hata: {0}", ex.Message);
            }
            finally
            {
                client.Close();
            }
        }

        private static void DoDhcpRenew(Random rng)
        {
            uint xid = (uint)rng.Next(1, int.MaxValue);
            UdpClient client = new UdpClient(AddressFamily.InterNetwork);
            client.Client.ReceiveTimeout = 3000;

            try
            {
                DhcpClientPacket req = new DhcpClientPacket();
                req.Op = 1;
                req.Htype = 1;
                req.Hlen = 6;
                req.Xid = xid;
                Buffer.BlockCopy(currentIp.GetAddressBytes(), 0, req.Ciaddr, 0, 4);
                Buffer.BlockCopy(macBytes, 0, req.Chaddr, 0, 6);
                req.MessageType = 3; // REQUEST
                req.RequestedIp = currentIp;
                req.ServerIdentifier = serverIp;

                byte[] bytes = req.ToBytes();
                client.Send(bytes, bytes.Length, new IPEndPoint(serverIp, serverPort));

                IPEndPoint fromEp = new IPEndPoint(IPAddress.Any, 0);
                byte[] ackBytes = client.Receive(ref fromEp);
                DhcpClientPacket ack = DhcpClientPacket.FromBytes(ackBytes, ackBytes.Length);
                if (ack == null || ack.MessageType != 5 || ack.Xid != xid)
                {
                    Console.WriteLine("Renew basarisiz.");
                    return;
                }

                currentIp = new IPAddress(ack.Yiaddr);
                leaseTime = ack.LeaseTime > 0 ? ack.LeaseTime : 3600;
                leaseExpiresUtc = DateTime.UtcNow.AddSeconds(leaseTime);
                Console.WriteLine("Renewed IP: {0} ({1}s)", currentIp, leaseTime);
            }
            catch (SocketException ex)
            {
                Console.WriteLine("Renew hatasi: {0}", ex.Message);
            }
            finally
            {
                client.Close();
            }
        }

        private static void DoDhcpRelease(Random rng)
        {
            uint xid = (uint)rng.Next(1, int.MaxValue);
            UdpClient client = new UdpClient(AddressFamily.InterNetwork);

            try
            {
                DhcpClientPacket rel = new DhcpClientPacket();
                rel.Op = 1;
                rel.Htype = 1;
                rel.Hlen = 6;
                rel.Xid = xid;
                Buffer.BlockCopy(currentIp.GetAddressBytes(), 0, rel.Ciaddr, 0, 4);
                Buffer.BlockCopy(macBytes, 0, rel.Chaddr, 0, 6);
                rel.MessageType = 7; // RELEASE
                rel.ServerIdentifier = serverIp;

                byte[] bytes = rel.ToBytes();
                client.Send(bytes, bytes.Length, new IPEndPoint(serverIp, serverPort));

                currentIp = IPAddress.Parse("0.0.0.0");
                subnetMask = IPAddress.Parse("0.0.0.0");
                gateway = IPAddress.Parse("0.0.0.0");
                Console.WriteLine("IP released.");
            }
            finally
            {
                client.Close();
            }
        }

        private static bool IsValidMac(string s)
        {
            string c = s.Replace(":", "").Replace("-", "").Trim();
            if (c.Length != 12) return false;
            for (int i = 0; i < 12; i++)
            {
                char ch = c[i];
                bool hex = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
                if (!hex) return false;
            }
            return true;
        }

        private static string NormalizeMac(string s)
        {
            string c = s.Replace(":", "").Replace("-", "").Trim().ToUpperInvariant();
            return string.Format("{0}:{1}:{2}:{3}:{4}:{5}",
                c.Substring(0, 2), c.Substring(2, 2), c.Substring(4, 2),
                c.Substring(6, 2), c.Substring(8, 2), c.Substring(10, 2));
        }

        private static void ParseMac(string mac, byte[] outBytes)
        {
            string c = mac.Replace(":", "");
            for (int i = 0; i < 6; i++)
            {
                outBytes[i] = byte.Parse(c.Substring(i * 2, 2), NumberStyles.HexNumber);
            }
        }

        private static string FormatMac(byte[] b)
        {
            return string.Format("{0:X2}:{1:X2}:{2:X2}:{3:X2}:{4:X2}:{5:X2}",
                b[0], b[1], b[2], b[3], b[4], b[5]);
        }
    }
}
