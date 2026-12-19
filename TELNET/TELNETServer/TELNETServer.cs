using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

class TELNETServer
{
    static string ip = "127.0.0.1";
    static int port = 23;
    static TcpListener sunucu;

    static void Main(string[] args)
    {
        try
        {
            KonfigurasyonOku();

            if (args.Length > 0)
                ip = args[0];

            if (args.Length > 1)
                port = int.Parse(args[1]);

            IPAddress adres = IPAddress.Parse(ip);

            if (!IPAddress.IsLoopback(adres))
            {
                Console.WriteLine("Loopback adresi kullaniniz.");
                return;
            }

            sunucu = new TcpListener(adres, port);
            sunucu.Start();

            Console.WriteLine("TELNET listening on "
                + ip + ":" + port);

            Thread baglantiThread = new Thread(BaglantiDinle);
            baglantiThread.IsBackground = true;
            baglantiThread.Start();

            while (true)
            {
                Console.Write("> ");
                string komut = Console.ReadLine();

                if (komut == null)
                    break;

                bool kapat;
                string cevap = KomutIsle(komut, out kapat);

                if (kapat)
                    break;

                Console.WriteLine(cevap);
            }
        }
        catch (Exception hata)
        {
            Console.WriteLine("Hata: " + hata.Message);
        }
        finally
        {
            if (sunucu != null)
                sunucu.Stop();
        }
    }

    // Konfigurasyon dosyasini okur
    static void KonfigurasyonOku()
    {
        string dosya = Path.Combine(
            AppDomain.CurrentDomain.BaseDirectory,
            "TELNETServer.conf");

        if (!File.Exists(dosya))
            return;

        foreach (string satir in File.ReadAllLines(dosya))
        {
            if (satir.StartsWith("ip="))
                ip = satir.Substring(3).Trim();

            else if (satir.StartsWith("port="))
                port = int.Parse(satir.Substring(5).Trim());
        }
    }

    // Gelen TCP baglantilarini dinler
    static void BaglantiDinle()
    {
        while (true)
        {
            try
            {
                TcpClient istemci = sunucu.AcceptTcpClient();

                Thread istemciThread = new Thread(
                    () => IstemciIsle(istemci));

                istemciThread.IsBackground = true;
                istemciThread.Start();
            }
            catch (SocketException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
        }
    }

    // Baglanan istemciyle haberlesir
    static void IstemciIsle(TcpClient istemci)
    {
        string adres = istemci.Client.RemoteEndPoint.ToString();

        Console.WriteLine("\nAccepted " + adres
            + " on " + istemci.Client.LocalEndPoint);

        try
        {
            using (istemci)
            using (NetworkStream akis = istemci.GetStream())
            {
                // TELNET secenek gorusmesi
                akis.Write(new byte[] { 255, 251, 1 }, 0, 3);
                akis.Write(new byte[] { 255, 251, 3 }, 0, 3);
                akis.Write(new byte[] { 255, 253, 3 }, 0, 3);

                StringBuilder komut = new StringBuilder();

                bool echo = false;
                bool crAlindi = false;

                MesajGonder(akis, "> ");

                while (true)
                {
                    int veri = akis.ReadByte();

                    if (veri == -1)
                        break;

                    // TELNET kontrol mesajlari
                    if (veri == 255)
                    {
                        int kontrol = akis.ReadByte();

                        if (kontrol == -1)
                            break;

                        if (kontrol >= 251 && kontrol <= 254)
                        {
                            int secenek = akis.ReadByte();

                            if (secenek == -1)
                                break;

                            if (kontrol == 253)
                            {
                                if (secenek == 1)
                                    echo = true;
                                else if (secenek != 3)
                                    akis.Write(new byte[]
                                    { 255, 252, (byte)secenek }, 0, 3);
                            }
                            else if (kontrol == 254 && secenek == 1)
                            {
                                echo = false;
                            }
                            else if (kontrol == 251 && secenek != 3)
                            {
                                akis.Write(new byte[]
                                { 255, 254, (byte)secenek }, 0, 3);
                            }
                        }
                        else if (kontrol == 250)
                        {
                            int onceki = -1;
                            int gelen;

                            while ((gelen = akis.ReadByte()) != -1)
                            {
                                if (onceki == 255 && gelen == 240)
                                    break;

                                onceki = gelen;
                            }
                        }

                        continue;
                    }

                    // CR sonrasindaki LF veya NUL'u atla
                    if (crAlindi)
                    {
                        crAlindi = false;

                        if (veri == 10 || veri == 0)
                            continue;
                    }

                    // Enter tusuna basildiginda komutu isle
                    if (veri == 13 || veri == 10)
                    {
                        crAlindi = veri == 13;

                        if (echo)
                            MesajGonder(akis, "\r\n");

                        string gelenKomut = komut.ToString();
                        komut.Clear();

                        Console.WriteLine("[" + ip + "] TELNET ("
                            + adres + "): " + gelenKomut);

                        bool kapat;
                        string cevap = KomutIsle(
                            gelenKomut, out kapat);

                        MesajGonder(akis, cevap + "\r\n");

                        if (kapat)
                            break;

                        MesajGonder(akis, "> ");
                    }

                    // Backspace tusunu isle
                    else if (veri == 8 || veri == 127)
                    {
                        if (komut.Length > 0)
                        {
                            komut.Length--;

                            if (echo)
                                MesajGonder(akis, "\b \b");
                        }
                    }

                    // Yazilan karakterleri biriktir
                    else if (veri >= 32 && veri <= 126)
                    {
                        komut.Append((char)veri);

                        if (echo)
                            MesajGonder(akis, ((char)veri).ToString());
                    }
                }
            }
        }
        catch (Exception hata)
        {
            Console.WriteLine("Baglanti hatasi: " + hata.Message);
        }
        finally
        {
            Console.WriteLine("Disconnected: " + adres);
        }
    }

    // Yerel ve uzak komutlari ortak olarak isle
    static string KomutIsle(string komut, out bool kapat)
    {
        kapat = false;
        komut = komut.Trim();

        if (komut == "show ip")
        {
            return ip;
        }
        else if (komut.StartsWith("echo "))
        {
            return komut.Substring(5);
        }
        else if (komut == "echo")
        {
            return "";
        }
        else if (komut == "exit" || komut == "quit")
        {
            kapat = true;
            return "Bye";
        }
        else
        {
            return "Gecersiz komut.";
        }
    }

    // Istemciye mesaj gonder
    static void MesajGonder(NetworkStream akis, string mesaj)
    {
        byte[] veri = Encoding.ASCII.GetBytes(mesaj);
        akis.Write(veri, 0, veri.Length);
    }
}