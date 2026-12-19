
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;

namespace LogServer
{
    internal class LogServer
    {
        static string ip = "127.0.0.5";
        static int port = 5514;
        static int maxLogs = 100;

        static List<string> logs = new List<string>();
        static object logLock = new object();

        static UdpClient udpClient;
        static bool running = true;

        static void Main(string[] args)
        {
            LoadConfig();

            try
            {
                // Komut satirindan IP verildiyse onu kullan
                if (args.Length > 0)
                {
                    IPAddress argumentIP;

                    if (!IPAddress.TryParse(args[0], out argumentIP))
                    {
                        Console.WriteLine("Gecersiz IP adresi!");
                        return;
                    }

                    ip = argumentIP.ToString();
                }
                IPAddress serverIP = IPAddress.Parse(ip);

                if (serverIP.GetAddressBytes()[0] != 127)
                {
                    Console.WriteLine("IP 127.0.0.0/8 aginda olmalidir.");
                    return;
                }

                if (port < 1 || port > 65535)
                {
                    Console.WriteLine("Gecersiz UDP portu!");
                    return;
                }
                udpClient = new UdpClient(
                    new IPEndPoint(serverIP, port));

                Thread receiver = new Thread(ReceiveLogs);
                receiver.IsBackground = true;
                receiver.Start();

                Console.WriteLine(
                    "LogServer baslatildi. IP=" + ip +
                    ", UDP=" + port);

                while (running)
                {
                    Console.Write("> ");
                    string command = Console.ReadLine();

                    if (command == null)
                        break;

                    command = command.Trim();

                    if (command == "show ip")
                    {
                        Console.WriteLine("IP: " + ip);
                    }
                    else if (command.StartsWith("echo "))
                    {
                        Console.WriteLine(command.Substring(5));
                    }
                    else if (command == "show logs")
                    {
                        ShowLogs();
                    }
                    else if (command == "exit" ||
                             command == "quit")
                    {
                        running = false;
                        break;
                    }
                    else
                    {
                        Console.WriteLine("Unknown command.");
                    }
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine("Error: " + ex.Message);
            }
            finally
            {
                running = false;

                if (udpClient != null)
                    udpClient.Close();

                Console.WriteLine("LogServer kapatildi.");
            }
        }

        static void LoadConfig()
        {
            string path = Path.Combine(
                AppDomain.CurrentDomain.BaseDirectory,
                "LogServer.conf");

            if (!File.Exists(path))
            {
                Console.WriteLine(
                    "Config bulunamadi. Varsayilan degerler kullaniliyor.");
                return;
            }

            string[] lines = File.ReadAllLines(path);

            foreach (string line in lines)
            {
                string[] parts = line.Split('=');

                if (parts.Length != 2)
                    continue;

                string key = parts[0].Trim();
                string value = parts[1].Trim();

                if (key == "ip")
                    ip = value;

                else if (key == "port")
                    int.TryParse(value, out port);

                else if (key == "maxLogs")
                    int.TryParse(value, out maxLogs);
            }
        }

        static void ReceiveLogs()
        {
            IPEndPoint remoteEndPoint =
                new IPEndPoint(IPAddress.Any, 0);

            while (running)
            {
                try
                {
                    byte[] data = udpClient.Receive(
                        ref remoteEndPoint);

                    string message =
                        System.Text.Encoding.UTF8.GetString(data);

                    string timestamp =
                        DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");

                    string logEntry =
                        "[" + timestamp + "] host=" +
                        remoteEndPoint.Address.ToString() +
                        " msg=" + message;

                    lock (logLock)
                    {
                        logs.Add(logEntry);

                        while (logs.Count > maxLogs)
                            logs.RemoveAt(0);
                    }

                    Console.WriteLine();
                    Console.WriteLine(logEntry);
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
                catch (SocketException)
                {
                    if (running)
                        Console.WriteLine("UDP socket error.");
                    break;
                }
            }
        }

        static void ShowLogs()
        {
            lock (logLock)
            {
                if (logs.Count == 0)
                {
                    Console.WriteLine("No logs available.");
                    return;
                }

                foreach (string log in logs)
                {
                    Console.WriteLine(log);
                }
            }
        }
    }
}
