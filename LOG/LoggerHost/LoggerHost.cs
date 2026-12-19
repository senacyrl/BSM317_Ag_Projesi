
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace LoggerHost
{
    internal class LoggerHost
    {
        static string ip = "127.0.0.9";
        static string serverIP = "127.0.0.5";
        static int port = 5514;

        static UdpClient sender;
        static IPEndPoint serverEndPoint;

        static void Main(string[] args)
        {
            LoadConfig();

            try
            {
                // Komut satirindan IP verildiyse kullan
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

                IPAddress checkIP = IPAddress.Parse(ip);

                if (checkIP.GetAddressBytes()[0] != 127)
                {
                    Console.WriteLine("IP 127.0.0.0/8 aginda olmalidir.");
                    return;
                }

                if (port < 1 || port > 65535)
                {
                    Console.WriteLine("Gecersiz UDP portu!");
                    return;
                }
                IPAddress localAddress = IPAddress.Parse(ip);
                IPAddress remoteAddress = IPAddress.Parse(serverIP);

                sender = new UdpClient();

                sender.Client.Bind(
                    new IPEndPoint(localAddress, 0));

                serverEndPoint =
                    new IPEndPoint(remoteAddress, port);

                Console.WriteLine(
                    "LoggerHost starting. IP=" + ip +
                    ", LogServer=" + serverIP + ":" + port);

                SendLog("LoggerHost (" + ip + ") starting.");

                while (true)
                {
                    Console.Write("> ");
                    string command = Console.ReadLine();

                    if (command == null)
                        break;

                    command = command.Trim();

                    if (command == "show ip")
                    {
                        SendLog("source=CONSOLE cmd=show_ip");
                        Console.WriteLine("IP: " + ip);
                    }
                    else if (command.StartsWith("echo "))
                    {
                        SendLog("source=CONSOLE cmd=echo");
                        Console.WriteLine(command.Substring(5));
                    }
                    else if (command.StartsWith("log "))
                    {
                        string message = command.Substring(4);

                        SendLog("source=CONSOLE event=" + message);

                        Console.WriteLine("Log sent.");
                    }
                    else if (command == "exit" ||
                             command == "quit")
                    {
                        SendLog("source=CONSOLE cmd=" + command);
                        SendLog("LoggerHost (" + ip + ") exiting.");
                        break;
                    }
                    else
                    {
                        SendLog("source=CONSOLE cmd=" + command);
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
                if (sender != null)
                    sender.Close();

                Console.WriteLine("exiting...");
            }
        }

        static void SendLog(string message)
        {
            byte[] data = Encoding.UTF8.GetBytes(message);

            sender.Send(
                data,
                data.Length,
                serverEndPoint);
        }

        static void LoadConfig()
        {
            string path = Path.Combine(
                AppDomain.CurrentDomain.BaseDirectory,
                "LoggerHost.conf");

            if (!File.Exists(path))
            {
                Console.WriteLine(
                    "Config not found. Default values used.");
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
                else if (key == "serverIP")
                    serverIP = value;
                else if (key == "port")
                {
                    int parsedPort;

                    if (int.TryParse(value, out parsedPort))
                        port = parsedPort;
                }
            }
        }
    }
}
