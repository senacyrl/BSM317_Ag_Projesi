// HTTPServer.cs - BSM317 Bilgisayar Aglari Projesi, HTTP modulu (C# 5 uyumlu)
// Kullanim: HTTPServer [IP adresi]
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

class HTTPServer
{
    // ---------- 1) VARSAYILAN DEGERLER ----------
    // Once bunlar gecerlidir, sonra .conf dosyasi, en son da arguman (IP) bunlari ezer.
    static string ip = "127.0.0.4";
    static int port = 80;
    static string root = "www";
    static string index = "index.html";

    const int MaxHeaderBytes = 16384;   // Cok uzun istekleri reddetmek icin sinir
    const int TimeoutMs = 60000;        // 60 sn veri gelmezse baglanti kapatilir

    static readonly object consoleLock = new object();

    // ---------- 2) PROGRAMIN BASLANGICI ----------
    static int Main(string[] args)
    {
        LoadConfig();
        if (args.Length > 0) ip = args[0];

        IPAddress address;
        if (!IPAddress.TryParse(ip, out address) || address.GetAddressBytes().Length != 4
            || address.GetAddressBytes()[0] != 127)
        {
            Console.WriteLine("Gecersiz IP: " + ip + " (127.x.x.x olmali)");
            return 1;
        }
        ip = address.ToString();

        // Goreli "www" yolunu, programin bulundugu klasore gore tam yola cevir
        root = Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, root));
        root = root.TrimEnd('\\', '/');

        // TCP soketini ac ve dinlemeye basla
        TcpListener listener = new TcpListener(address, port);
        try
        {
            listener.Start();
        }
        catch (SocketException ex)
        {
            Console.WriteLine("Port acilamadi " + ip + ":" + port + " -> " + ex.Message);
            return 1;
        }
        Console.WriteLine("HTTP listening on " + ip + ":" + port + " (Root: " + root + ")");

        // Istemcileri ayri bir thread bekler; ana thread klavye komutlarini okur
        Thread acceptThread = new Thread(delegate() { AcceptLoop(listener); });
        acceptThread.IsBackground = true;
        acceptThread.Start();

        CommandLoop();
        return 0;
    }

    // ---------- 3) KONFIGURASYON DOSYASI ----------
    static void LoadConfig()
    {
        string file = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "HTTPServer.conf");
        if (!File.Exists(file))
        {
            Console.WriteLine("HTTPServer.conf bulunamadi, varsayilan degerler kullaniliyor.");
            return;
        }
        foreach (string raw in File.ReadAllLines(file))
        {
            string line = raw.Trim();
            int eq = line.IndexOf('=');
            if (line.StartsWith("#") || eq < 0) continue;   // yorum ya da bos satir

            string key = line.Substring(0, eq).Trim().ToLowerInvariant();
            string value = line.Substring(eq + 1).Trim();
            int number;
            if (key == "ip") ip = value;
            else if (key == "port" && int.TryParse(value, out number) && number > 0 && number < 65536) port = number;
            else if (key == "root") root = value;
            else if (key == "index") index = value;
            else Console.WriteLine("Konfigurasyonda gecersiz satir: " + line);
        }
    }

    // ---------- 4) HOST KOMUTLARI (show ip, echo, exit, quit) ----------
    static void CommandLoop()
    {
        while (true)
        {
            lock (consoleLock) Console.Write(">");
            string line = Console.ReadLine();
            if (line == null) return;
            line = line.Trim();
            string lower = line.ToLowerInvariant();

            if (lower == "exit" || lower == "quit") return;
            else if (lower == "show ip") Console.WriteLine(ip);
            else if (lower == "echo") Console.WriteLine();
            else if (lower.StartsWith("echo ")) Console.WriteLine(line.Substring(5));
            else if (line != "") Console.WriteLine("Bilinmeyen komut: " + line);
        }
    }

    // ---------- 5) BAGLANTI KABULU ----------
    static void AcceptLoop(TcpListener listener)
    {
        while (true)
        {
            TcpClient client = listener.AcceptTcpClient();
            // Her istemci icin ayri thread: biri yavassa digerleri beklemez
            Thread t = new Thread(delegate() { HandleClient(client); });
            t.IsBackground = true;
            t.Start();
        }
    }

    // ---------- 6) BIR ISTEMCIYE HIZMET ----------
    static void HandleClient(TcpClient client)
    {
        try
        {
            using (client)
            {
                string remote = client.Client.RemoteEndPoint.ToString();
                client.ReceiveTimeout = TimeoutMs;
                client.SendTimeout = TimeoutMs;
                NetworkStream stream = client.GetStream();

                HandleRequest(stream, remote);

                // Cevap bitti: gonderme yonunu kapat, istemcinin kalan verisini kisa sure oku
                client.Client.Shutdown(SocketShutdown.Send);
                client.ReceiveTimeout = 1000;
                byte[] rest = new byte[1024];
                int limit = 64;
                while (limit-- > 0 && stream.Read(rest, 0, rest.Length) > 0) { }
            }
        }
        catch (IOException) { }       // istemci baglantiyi kesti ya da zaman asimi
        catch (SocketException) { }
        catch (Exception ex) { Log("HTTP hata: " + ex.Message); }
    }

    // ---------- 7) HTTP REQUEST'IN COZUMLENMESI ----------
    static void HandleRequest(NetworkStream stream, string remote)
    {
        int total = 0;

        // Ilk satir: METOT HEDEF SURUM   ornek: GET /index.html HTTP/1.1
        string requestLine = ReadLine(stream, ref total);
        if (requestLine == null && total == 0) return;   // hic veri gondermeden kapatti

        string[] parts = requestLine == null ? new string[0] : requestLine.Split(' ');
        if (parts.Length != 3 || !IsMethodName(parts[0]) || !parts[1].StartsWith("/")
            || (parts[2] != "HTTP/1.1" && parts[2] != "HTTP/1.0"))
        {
            SendError(stream, 400, "Bad Request", true);
            Log("HTTP bad request from " + remote + " -> 400");
            return;
        }
        string method = parts[0];
        string target = parts[1];
        string version = parts[2];
        bool sendBody = method != "HEAD";                // HEAD cevabinda govde olmaz

        // Header satirlari: "Ad: deger". Bos satir gelince header'lar biter.
        Dictionary<string, string> headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        bool valid = true;
        while (true)
        {
            string line = ReadLine(stream, ref total);
            if (line == null) { valid = false; break; }
            if (line == "") break;
            int colon = line.IndexOf(':');
            if (colon <= 0 || line.IndexOf(' ', 0, colon) >= 0) { valid = false; break; }
            headers[line.Substring(0, colon)] = line.Substring(colon + 1).Trim();
        }
        // HTTP/1.1'de Host header'i zorunludur
        if (version == "HTTP/1.1" && !headers.ContainsKey("Host")) valid = false;

        string info = "HTTP " + method + " " + target + " from " + remote + " -> ";
        if (!valid)
        {
            SendError(stream, 400, "Bad Request", sendBody);
            Log(info + "400");
            return;
        }
        if (method != "GET" && method != "HEAD")
        {
            SendError(stream, 501, "Not Implemented", true);
            Log(info + "501");
            return;
        }

        string file = FindFile(target);
        if (file == null)
        {
            SendError(stream, 404, "Not Found", sendBody);
            Log(info + "404");
            return;
        }

        byte[] body = File.ReadAllBytes(file);
        SendResponse(stream, 200, "OK", ContentType(file), body, sendBody);
        Log(info + "200 (" + (sendBody ? body.Length : 0) + " bytes)");
    }

    // TCP akisindan satir sonuna (\n) kadar okur. Baglanti biterse ya da sinir asilirsa null doner.
    static string ReadLine(NetworkStream stream, ref int total)
    {
        StringBuilder sb = new StringBuilder();
        while (total < MaxHeaderBytes)
        {
            int b = stream.ReadByte();
            if (b < 0) return null;
            total++;
            if (b == '\n') return sb.ToString().TrimEnd('\r');
            sb.Append((char)b);
        }
        return null;
    }

    static bool IsMethodName(string s)
    {
        if (s.Length == 0) return false;
        foreach (char c in s) if (c < 'A' || c > 'Z') return false;
        return true;
    }

    // ---------- 8) ISTENEN ADRESI DOSYAYA CEVIRME ----------
    static string FindFile(string target)
    {
        try
        {
            string path = target.Split('?')[0];                  // ?a=b kismini at
            path = Uri.UnescapeDataString(path).TrimStart('/');   // %20 -> bosluk
            string full = Path.GetFullPath(Path.Combine(root, path));

            // Guvenlik: "/../gizli.txt" gibi isteklerle root disina cikilamaz
            string prefix = root + Path.DirectorySeparatorChar;
            if (!(full + Path.DirectorySeparatorChar).StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return null;

            if (Directory.Exists(full)) full = Path.Combine(full, index);   // "/" -> index.html
            return File.Exists(full) ? full : null;
        }
        catch (ArgumentException) { return null; }       // dosya adinda gecersiz karakter
        catch (NotSupportedException) { return null; }
        catch (PathTooLongException) { return null; }
    }

    static string ContentType(string file)
    {
        switch (Path.GetExtension(file).ToLowerInvariant())
        {
            case ".html":
            case ".htm": return "text/html; charset=utf-8";
            case ".css": return "text/css; charset=utf-8";
            case ".js": return "text/javascript; charset=utf-8";
            case ".txt": return "text/plain; charset=utf-8";
            case ".jpg":
            case ".jpeg": return "image/jpeg";
            case ".png": return "image/png";
            case ".gif": return "image/gif";
            case ".ico": return "image/x-icon";
            default: return "application/octet-stream";
        }
    }

    // ---------- 9) HTTP RESPONSE'UN HAZIRLANMASI ----------
    static void SendResponse(NetworkStream stream, int code, string reason,
                             string contentType, byte[] body, bool sendBody)
    {
        string header =
            "HTTP/1.1 " + code + " " + reason + "\r\n" +                 // durum satiri
            "Date: " + DateTime.UtcNow.ToString("R") + "\r\n" +
            "Server: BSM317-HTTPServer\r\n" +
            "Content-Type: " + contentType + "\r\n" +                    // icerigin turu
            "Content-Length: " + body.Length + "\r\n" +                  // govdenin bayt sayisi
            "Connection: close\r\n" +                                    // cevaptan sonra kapat
            "\r\n";                                                      // bos satir: header bitti
        byte[] headerBytes = Encoding.ASCII.GetBytes(header);
        stream.Write(headerBytes, 0, headerBytes.Length);
        if (sendBody) stream.Write(body, 0, body.Length);
    }

    static void SendError(NetworkStream stream, int code, string reason, bool sendBody)
    {
        string title = code + " " + reason;
        string html = "<html><head><title>" + title + "</title></head><body><h1>" + title + "</h1></body></html>\r\n";
        SendResponse(stream, code, reason, "text/html; charset=utf-8", Encoding.UTF8.GetBytes(html), sendBody);
    }

    // ---------- 10) OLAYLARI EKRANA YAZMA ----------
    static void Log(string message)
    {
        lock (consoleLock)
        {
            Console.WriteLine();
            Console.WriteLine(message);
            Console.Write(">");
        }
    }
}
