using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

class DNSServer
{
    // Varsayilan degerler (conf yoksa bunlar kullanilir)
    static string ip = "127.0.0.3";
    static int port = 53;
    static string confFile = "DNSServer.conf";
    static int ttl = 3600;

    // Kayitlar: isim -> deger (anahtarlar kucuk harfle tutulur)
    static Dictionary<string, string> aRecords = new Dictionary<string, string>();
    static Dictionary<string, string> nsRecords = new Dictionary<string, string>();
    static Dictionary<string, string> ptrRecords = new Dictionary<string, string>();

    static UdpClient udp;

    static void Main(string[] args)
    {
        LoadConfig();

        // Argüman verilmisse conf'taki IP'yi ezer
        if (args.Length > 0)
        {
            ip = args[0];
        }

        try
        {
            udp = new UdpClient(new IPEndPoint(IPAddress.Parse(ip), port));
        }
        catch (FormatException)
        {
            Console.WriteLine("Gecersiz IP adresi: " + ip);
            return;
        }
        catch (SocketException ex)
        {
            Console.WriteLine("Port acilamadi: " + ex.Message);
            return;
        }

        Console.WriteLine("DNS listening on " + ip + ":" + port);

        Thread listener = new Thread(ListenLoop);
        listener.IsBackground = true;
        listener.Start();

        CommandLoop();
    }

    static void ListenLoop()
    {
        while (true)
        {
            try
            {
                IPEndPoint remote = new IPEndPoint(IPAddress.Any, 0);
                byte[] data = udp.Receive(ref remote);

                HandlePacket(data, remote);
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException)
            {
                // Paket alinirken hata olursa dongu devam etsin
            }
            catch (Exception ex)
            {
                // Beklenmeyen hata thread'i oldurmesin
                Console.WriteLine("Hata: " + ex.Message);
            }
        }
    }

    // Isim conf'ta herhangi bir turde var mi?
    static bool NameExists(string key)
    {
        return aRecords.ContainsKey(key) || nsRecords.ContainsKey(key) || ptrRecords.ContainsKey(key);
    }

    // Gelen sorguyu cozer, cevabi hazirlar ve gonderir
    static void HandlePacket(byte[] data, IPEndPoint remote)
    {
        try
        {
            if (data.Length < 12)
            {
                return;
            }

            // ---- Header'dan okunanlar ----
            int id = (data[0] << 8) | data[1];
            int flags = (data[2] << 8) | data[3];
            int qdCount = (data[4] << 8) | data[5];

            if ((flags & 0x8000) != 0)
            {
                return; // QR=1: bu bir cevap, sorgu degil
            }
            if (qdCount < 1)
            {
                return;
            }

            // ---- Question bolumu ----
            int pos = 12;
            string name = ReadName(data, ref pos);
            int qtype = (data[pos] << 8) | data[pos + 1];
            pos += 2;
            int qclass = (data[pos] << 8) | data[pos + 1];
            pos += 2;

            string key = name.ToLower();
            int rcode = 3;          // varsayilan: NXDOMAIN
            int answerCount = 0;
            int additionalCount = 0;
            List<byte> answerPart = new List<byte>();
            List<byte> additionalPart = new List<byte>();
            string shown = "";

            if (qtype == 1 && aRecords.ContainsKey(key))
            {
                // A sorgusu: RDATA = 4 bayt IP
                string target = aRecords[key];
                rcode = 0;
                answerCount = 1;
                answerPart.Add(0xC0);       // compression pointer
                answerPart.Add(0x0C);       // soru adina isaret (12. bayt)
                AddU16(answerPart, 1);      // TYPE = A
                AddU16(answerPart, 1);      // CLASS = IN
                AddU32(answerPart, ttl);    // TTL
                AddU16(answerPart, 4);      // RDLENGTH
                answerPart.AddRange(IPAddress.Parse(target).GetAddressBytes()); // RDATA
                shown = target;
            }
            else if (qtype == 2 && nsRecords.ContainsKey(key))
            {
                // NS sorgusu: RDATA = etiketli isim
                string nsName = nsRecords[key];
                byte[] nsBytes = EncodeName(nsName);
                rcode = 0;
                answerCount = 1;
                answerPart.Add(0xC0);
                answerPart.Add(0x0C);
                AddU16(answerPart, 2);      // TYPE = NS
                AddU16(answerPart, 1);      // CLASS = IN
                AddU32(answerPart, ttl);
                AddU16(answerPart, nsBytes.Length); // RDLENGTH
                answerPart.AddRange(nsBytes);       // RDATA
                shown = nsName;

                // Additional: NS adinin A kaydi varsa onu da ekle
                string nsKey = nsName.ToLower();
                if (aRecords.ContainsKey(nsKey))
                {
                    additionalCount = 1;
                    additionalPart.AddRange(EncodeName(nsName));  // NAME
                    AddU16(additionalPart, 1);                    // TYPE = A
                    AddU16(additionalPart, 1);                    // CLASS = IN
                    AddU32(additionalPart, ttl);
                    AddU16(additionalPart, 4);
                    additionalPart.AddRange(IPAddress.Parse(aRecords[nsKey]).GetAddressBytes());
                }
            }
            else if (qtype == 12 && ptrRecords.ContainsKey(key))
            {
                // PTR sorgusu: RDATA = etiketli isim (nslookup'in "UnKnown" sorusu)
                string ptrName = ptrRecords[key];
                byte[] ptrBytes = EncodeName(ptrName);
                rcode = 0;
                answerCount = 1;
                answerPart.Add(0xC0);
                answerPart.Add(0x0C);
                AddU16(answerPart, 12);     // TYPE = PTR
                AddU16(answerPart, 1);      // CLASS = IN
                AddU32(answerPart, ttl);
                AddU16(answerPart, ptrBytes.Length); // RDLENGTH
                answerPart.AddRange(ptrBytes);       // RDATA
                shown = ptrName;
            }
            else if (NameExists(key))
            {
                // Isim var ama istenen turde kayit yok (ornegin AAAA): NODATA
                // RCODE=0, cevap sayisi 0
                rcode = 0;
            }

            // ---- Cevap paketi ----
            List<byte> resp = new List<byte>();
            AddU16(resp, id);                                   // ID aynen kopyalanir
            int respFlags = 0x8000 | 0x0400 | 0x0080 | (flags & 0x0100) | rcode;
            // 0x8000 QR=1, 0x0400 AA=1, 0x0080 RA=1, RD sorgudan, RCODE
            AddU16(resp, respFlags);
            AddU16(resp, 1);                                    // QDCOUNT
            AddU16(resp, answerCount);                          // ANCOUNT
            AddU16(resp, 0);                                    // NSCOUNT
            AddU16(resp, additionalCount);                      // ARCOUNT

            for (int i = 12; i < pos; i++)                      // Question aynen geri
            {
                resp.Add(data[i]);
            }
            resp.AddRange(answerPart);
            resp.AddRange(additionalPart);

            byte[] respBytes = resp.ToArray();
            udp.Send(respBytes, respBytes.Length, remote);

            // ---- Ekrana olay yaz ----
            string result;
            if (rcode == 3)
            {
                result = "NXDOMAIN (0 ans)";
            }
            else if (answerCount == 0)
            {
                result = "NODATA (0 ans)";
            }
            else
            {
                result = shown + " (" + answerCount + " ans)";
            }
            Console.WriteLine();
            Console.WriteLine("DNS query from " + remote + ": " + TypeName(qtype) + " " + name + " -> " + result);
            Console.Write(">");
        }
        catch (IndexOutOfRangeException)
        {
            // Bozuk/kisa paket, yok say
        }
        catch (ArgumentException)
        {
            // Bozuk isim uzunlugu vb., yok say
        }
    }

    // 16 bit sayiyi big-endian ekler
    static void AddU16(List<byte> list, int value)
    {
        list.Add((byte)((value >> 8) & 0xFF));
        list.Add((byte)(value & 0xFF));
    }

    // 32 bit sayiyi big-endian ekler
    static void AddU32(List<byte> list, int value)
    {
        list.Add((byte)((value >> 24) & 0xFF));
        list.Add((byte)((value >> 16) & 0xFF));
        list.Add((byte)((value >> 8) & 0xFF));
        list.Add((byte)(value & 0xFF));
    }

    // "ns1.ex" -> 03 n s 1 02 e x 00
    static byte[] EncodeName(string name)
    {
        List<byte> result = new List<byte>();
        string[] labels = name.Split('.');
        foreach (string label in labels)
        {
            if (label.Length == 0)
            {
                continue;
            }
            byte[] b = Encoding.ASCII.GetBytes(label);
            result.Add((byte)b.Length);
            result.AddRange(b);
        }
        result.Add(0);
        return result.ToArray();
    }

    // Etiketli ismi okur: 03 www 02 ex 00  ->  "www.ex"
    static string ReadName(byte[] data, ref int pos)
    {
        StringBuilder sb = new StringBuilder();
        while (data[pos] != 0)
        {
            int len = data[pos];
            if (len > 63)
            {
                throw new ArgumentException("gecersiz etiket uzunlugu");
            }
            pos++;
            sb.Append(Encoding.ASCII.GetString(data, pos, len));
            sb.Append('.');
            pos += len;
        }
        pos++; // sondaki 0 baytini atla

        if (sb.Length > 0)
        {
            sb.Length = sb.Length - 1;
        }
        return sb.ToString();
    }

    // "127.0.0.3" -> "3.0.0.127.in-addr.arpa"
    static string ReverseName(string address)
    {
        string[] parts = address.Split('.');
        Array.Reverse(parts);
        return string.Join(".", parts) + ".in-addr.arpa";
    }

    static string TypeName(int qtype)
    {
        if (qtype == 1) return "A";
        if (qtype == 2) return "NS";
        if (qtype == 12) return "PTR";
        if (qtype == 28) return "AAAA";
        return "QTYPE" + qtype;
    }

    static bool ValidIp(string s)
    {
        IPAddress tmp;
        return IPAddress.TryParse(s, out tmp);
    }

    static void LoadConfig()
    {
        if (!File.Exists(confFile))
        {
            Console.WriteLine("Conf dosyasi bulunamadi, varsayilanlar kullaniliyor.");
            return;
        }

        string[] lines = File.ReadAllLines(confFile);
        foreach (string raw in lines)
        {
            string line = raw.Trim();
            if (line.Length == 0 || line.StartsWith("#"))
            {
                continue;
            }

            int eq = line.IndexOf('=');
            if (eq < 0)
            {
                Console.WriteLine("Conf: gecersiz satir atlandi: " + line);
                continue;
            }

            string key = line.Substring(0, eq).Trim().ToLower();
            string value = line.Substring(eq + 1).Trim();

            if (key == "ip")
            {
                if (ValidIp(value))
                {
                    ip = value;
                }
                else
                {
                    Console.WriteLine("Conf: gecersiz ip atlandi: " + value);
                }
            }
            else if (key == "port")
            {
                int p;
                if (int.TryParse(value, out p) && p > 0 && p < 65536)
                {
                    port = p;
                }
                else
                {
                    Console.WriteLine("Conf: gecersiz port atlandi: " + value);
                }
            }
            else if (key == "a" || key == "ns" || key == "ptr")
            {
                // "isim deger" seklinde iki parca
                string[] parts = value.Split(new char[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length != 2)
                {
                    Console.WriteLine("Conf: gecersiz kayit atlandi: " + line);
                    continue;
                }

                if (key == "a")
                {
                    if (!ValidIp(parts[1]))
                    {
                        Console.WriteLine("Conf: gecersiz A kaydi atlandi: " + line);
                        continue;
                    }
                    aRecords[parts[0].ToLower()] = parts[1];
                }
                else if (key == "ns")
                {
                    nsRecords[parts[0].ToLower()] = parts[1];
                }
                else
                {
                    if (!ValidIp(parts[0]))
                    {
                        Console.WriteLine("Conf: gecersiz PTR kaydi atlandi: " + line);
                        continue;
                    }
                    // ptr=127.0.0.3 ns1.ex  ->  3.0.0.127.in-addr.arpa -> ns1.ex
                    ptrRecords[ReverseName(parts[0]).ToLower()] = parts[1];
                }
            }
        }
    }

    static void ShowRecords()
    {
        foreach (KeyValuePair<string, string> kv in nsRecords)
        {
            Console.WriteLine("NS  " + kv.Key + " -> " + kv.Value);
        }
        foreach (KeyValuePair<string, string> kv in aRecords)
        {
            Console.WriteLine("A   " + kv.Key + " -> " + kv.Value);
        }
        foreach (KeyValuePair<string, string> kv in ptrRecords)
        {
            Console.WriteLine("PTR " + kv.Key + " -> " + kv.Value);
        }
    }

    static void CommandLoop()
    {
        while (true)
        {
            Console.Write(">");
            string line = Console.ReadLine();
            if (line == null)
            {
                break;
            }
            line = line.Trim();

            if (line == "show ip")
            {
                Console.WriteLine(ip);
            }
            else if (line == "show records")
            {
                ShowRecords();
            }
            else if (line.StartsWith("echo "))
            {
                Console.WriteLine(line.Substring(5));
            }
            else if (line == "exit" || line == "quit")
            {
                break;
            }
            else if (line.Length > 0)
            {
                Console.WriteLine("Bilinmeyen komut");
            }
        }
    }
}