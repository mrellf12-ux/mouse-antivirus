using System;
using System.Drawing;
using System.Windows.Forms;

namespace MouseAntivirus
{
    internal static class Theme
    {
        public static readonly Color Background = Color.FromArgb(243, 246, 251);
        public static readonly Color Header = Color.FromArgb(11, 31, 58);
        public static readonly Color HeaderSub = Color.FromArgb(159, 179, 200);
        public static readonly Color Accent = Color.FromArgb(11, 108, 251);
        public static readonly Color AccentDark = Color.FromArgb(9, 88, 217);
        public static readonly Color AccentSoft = Color.FromArgb(234, 242, 255);
        public static readonly Color Text = Color.FromArgb(15, 23, 42);
        public static readonly Color Muted = Color.FromArgb(100, 116, 139);
        public static readonly Color Border = Color.FromArgb(226, 232, 240);
        public static readonly Color Green = Color.FromArgb(22, 163, 74);
        public static readonly Color Red = Color.FromArgb(220, 38, 38);
        public static readonly Color Orange = Color.FromArgb(217, 119, 6);
        public static readonly Color Card = Color.White;

        public static Font Font(float size)
        {
            return new Font("Segoe UI", size, FontStyle.Regular, GraphicsUnit.Point);
        }

        public static Font Bold(float size)
        {
            return new Font("Segoe UI", size, FontStyle.Bold, GraphicsUnit.Point);
        }

        public static Button MakeButton(string text, int width, bool primary)
        {
            Button b = new Button();
            b.Text = text;
            b.Width = width;
            b.Height = 38;
            b.FlatStyle = FlatStyle.Flat;
            b.Cursor = Cursors.Hand;
            b.Font = Font(9.5f);
            b.TextAlign = ContentAlignment.MiddleCenter;
            b.UseVisualStyleBackColor = false;
            if (primary)
            {
                b.BackColor = Accent;
                b.ForeColor = Color.White;
                b.FlatAppearance.BorderSize = 0;
                b.FlatAppearance.MouseOverBackColor = AccentDark;
                b.FlatAppearance.MouseDownBackColor = Color.FromArgb(7, 70, 180);
            }
            else
            {
                b.BackColor = Color.White;
                b.ForeColor = Text;
                b.FlatAppearance.BorderSize = 1;
                b.FlatAppearance.BorderColor = Color.FromArgb(203, 213, 225);
                b.FlatAppearance.MouseOverBackColor = Color.FromArgb(241, 245, 249);
            }
            return b;
        }

        public static string SizeText(long bytes)
        {
            if (bytes < 1024) return bytes + " Б";
            if (bytes < 1024L * 1024L) return String.Format("{0:F1} КБ", bytes / 1024.0);
            if (bytes < 1024L * 1024L * 1024L) return String.Format("{0:F1} МБ", bytes / (1024.0 * 1024.0));
            return String.Format("{0:F2} ГБ", bytes / (1024.0 * 1024.0 * 1024.0));
        }

        public static string Shorten(string text, int max)
        {
            if (String.IsNullOrEmpty(text)) return String.Empty;
            if (text.Length <= max) return text;
            return text.Substring(0, Math.Max(0, max - 1)) + "…";
        }
    }

    internal class BufferedListView : ListView
    {
        public BufferedListView()
        {
            DoubleBuffered = true;
            SetStyle(ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint, true);
        }
    }

    internal class CardPanel : Panel
    {
        public CardPanel()
        {
            BackColor = Theme.Card;
            DoubleBuffered = true;
            ResizeRedraw = true;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            using (Pen pen = new Pen(Theme.Border))
            {
                e.Graphics.DrawRectangle(pen, 0, 0, Width - 1, Height - 1);
            }
        }
    }
}
