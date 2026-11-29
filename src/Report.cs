using System;
using System.Collections.Generic;

namespace DbdAudit
{
    internal enum Level { Critico, Advertencia, Info, Ok }

    // Acumula las lineas del reporte, las muestra en consola con color y separa los hallazgos por nivel.
    internal sealed class Report
    {
        public readonly List<string> Lines = new List<string>();
        public readonly List<string> Criticals = new List<string>();
        public readonly List<string> Warnings = new List<string>();
        public readonly List<string> Infos = new List<string>();

        public void Line(string text)
        {
            Line(text, ConsoleColor.Gray);
        }

        public void Line(string text, ConsoleColor color)
        {
            if (text == null) text = "";
            Lines.Add(text);
            try
            {
                Console.ForegroundColor = color;
                Console.WriteLine(text);
                Console.ResetColor();
            }
            catch { }
        }

        public void Section(string title)
        {
            Line("");
            Line(new string('=', 88), ConsoleColor.Cyan);
            Line("  " + title, ConsoleColor.Cyan);
            Line(new string('=', 88), ConsoleColor.Cyan);
        }

        public void Finding(Level level, string category, string message)
        {
            switch (level)
            {
                case Level.Critico:
                    Criticals.Add("[CRITICO] [" + category + "] " + message);
                    Line("  [!] CRITICO     : " + message, ConsoleColor.Red);
                    break;
                case Level.Advertencia:
                    Warnings.Add("[ADVERTENCIA] [" + category + "] " + message);
                    Line("  [*] ADVERTENCIA : " + message, ConsoleColor.Yellow);
                    break;
                case Level.Info:
                    Infos.Add("[INFO] [" + category + "] " + message);
                    Line("  [i] INFO        : " + message, ConsoleColor.DarkCyan);
                    break;
                default:
                    Line("  [OK]            : " + message, ConsoleColor.Green);
                    break;
            }
        }
    }
}
