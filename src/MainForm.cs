using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace MouseAntivirus
{
    internal class MainForm : Form
    {
        private readonly CommandLine _cli;
        private readonly AppConfig _config;
        private readonly SignatureStore _signatures;
        private readonly ScanEngine _engine;
        private readonly QuarantineManager _quarantine;
        private RealtimeProtection _realtime;
        private CancellationTokenSource _cts;
        private bool _scanning;
        private bool _exiting;
        private bool _startHidden;
        private bool _hideBalloonShown;
        private ScanReport _lastReport;
        private readonly List<ScanResult> _detections = new List<ScanResult>();
        private DateTime _lastBalloon = DateTime.MinValue;

        private Label _lblProtection;
        private Label _lblProtectionSub;
        private ToolStripStatusLabel _lblFooterRight;
        private Panel _pageScan;
        private Panel _pageQuarantine;
        private Panel _pageLog;
        private Panel _pageSettings;
        private Button[] _navButtons;

        private ListView _scanList;
        private Label _lblResultsCount;
        private Label _lblScanStatus;
        private Label _lblScanDetail;
        private Label _lblScanCounts;
        private ProgressBar _progress;
        private Button _btnQuick;
        private Button _btnFull;
        private Button _btnFolder;
        private Button _btnStop;

        private ListView _quarantineList;
        private Label _lblQuarantineCount;

        private RichTextBox _logBox;

        private CheckBox _chkRealtime;
        private CheckBox _chkAutoSig;
        private CheckBox _chkAutoHeur;
        private CheckBox _chkStartup;
        private CheckBox _chkHeuristics;
        private NumericUpDown _numMax;
        private ListBox _lstExclusions;
        private Label _lblAboutVersion;
        private Label _lblAboutDb;
        private Label _lblAboutMode;
        private Label _lblAboutLimits;

        private NotifyIcon _tray;
        private ToolStripMenuItem _miRealtime;

        public MainForm(CommandLine cli)
        {
            _cli = cli;
            _startHidden = cli.StartTray;
            _config = AppConfig.Load();
            _signatures = new SignatureStore();
            _signatures.Load();
            _engine = new ScanEngine(_signatures);
            _quarantine = new QuarantineManager(AppPaths.DataDir);

            Text = "Mouse Antivirus";
            StartPosition = FormStartPosition.CenterScreen;
            Size = new Size(1120, 760);
            MinimumSize = new Size(980, 660);
            BackColor = Theme.Background;
            Font = Theme.Font(9F);
            AutoScaleMode = AutoScaleMode.Dpi;
            DoubleBuffered = true;
            try { Icon = System.Drawing.Icon.ExtractAssociatedIcon(Application.ExecutablePath); }
            catch { }

            BuildUi();
            LoadInitialState();
            CreateTray();
        }

        private void BuildUi()
        {
            SuspendLayout();
            Panel host = new Panel();
            host.Dock = DockStyle.Fill;
            host.Padding = new Padding(18);
            host.BackColor = Theme.Background;

            Panel sidebar = BuildSidebar();
            Panel header = BuildHeader();
            StatusStrip status = BuildStatusStrip();

            Controls.Add(host);
            Controls.Add(sidebar);
            Controls.Add(status);
            Controls.Add(header);

            _pageScan = BuildScanPage();
            _pageQuarantine = BuildQuarantinePage();
            _pageLog = BuildLogPage();
            _pageSettings = BuildSettingsPage();
            host.Controls.Add(_pageScan);
            host.Controls.Add(_pageQuarantine);
            host.Controls.Add(_pageLog);
            host.Controls.Add(_pageSettings);
            _pageQuarantine.Visible = false;
            _pageLog.Visible = false;
            _pageSettings.Visible = false;

            ResumeLayout(false);
        }

        private Panel BuildHeader()
        {
            Panel header = new Panel();
            header.Dock = DockStyle.Top;
            header.Height = 96;
            header.BackColor = Theme.Header;

            PictureBox logo = new PictureBox();
            logo.Location = new Point(22, 18);
            logo.Size = new Size(58, 58);
            logo.SizeMode = PictureBoxSizeMode.Zoom;
            logo.BackColor = Color.Transparent;
            Image image = LoadLogo();
            if (image != null) logo.Image = image;
            header.Controls.Add(logo);

            Label title = new Label();
            title.Text = "Mouse Antivirus";
            title.ForeColor = Color.White;
            title.Font = Theme.Bold(20F);
            title.AutoSize = true;
            title.BackColor = Color.Transparent;
            title.Location = new Point(94, 15);
            header.Controls.Add(title);

            Label subtitle = new Label();
            subtitle.Text = "Локальный антивирус · сигнатуры + эвристика · карантин";
            subtitle.ForeColor = Theme.HeaderSub;
            subtitle.Font = Theme.Font(9F);
            subtitle.AutoSize = true;
            subtitle.BackColor = Color.Transparent;
            subtitle.Location = new Point(96, 52);
            header.Controls.Add(subtitle);

            Panel statusPanel = new Panel();
            statusPanel.Width = 270;
            statusPanel.Height = 58;
            statusPanel.BackColor = Color.FromArgb(17, 44, 80);
            statusPanel.Anchor = AnchorStyles.Top | AnchorStyles.Right;

            _lblProtection = new Label();
            _lblProtection.Text = "●  ЗАЩИТА АКТИВНА";
            _lblProtection.ForeColor = Color.FromArgb(74, 222, 128);
            _lblProtection.Font = Theme.Bold(10F);
            _lblProtection.AutoSize = true;
            _lblProtection.BackColor = Color.Transparent;
            _lblProtection.Location = new Point(14, 8);
            statusPanel.Controls.Add(_lblProtection);

            _lblProtectionSub = new Label();
            _lblProtectionSub.Text = "Мониторинг папок включён";
            _lblProtectionSub.ForeColor = Theme.HeaderSub;
            _lblProtectionSub.Font = Theme.Font(8F);
            _lblProtectionSub.AutoSize = true;
            _lblProtectionSub.BackColor = Color.Transparent;
            _lblProtectionSub.Location = new Point(16, 33);
            statusPanel.Controls.Add(_lblProtectionSub);

            header.Controls.Add(statusPanel);
            header.Resize += delegate
            {
                statusPanel.Location = new Point(header.Width - statusPanel.Width - 26, 18);
            };
            statusPanel.Location = new Point(header.Width - statusPanel.Width - 26, 18);

            Panel line = new Panel();
            line.Dock = DockStyle.Bottom;
            line.Height = 3;
            line.BackColor = Theme.Accent;
            header.Controls.Add(line);
            return header;
        }

        private Panel BuildSidebar()
        {
            Panel sidebar = new Panel();
            sidebar.Dock = DockStyle.Left;
            sidebar.Width = 204;
            sidebar.BackColor = Color.White;

            Panel bottom = new Panel();
            bottom.Dock = DockStyle.Bottom;
            bottom.Height = 86;
            bottom.BackColor = Color.White;
            Label version = new Label();
            version.Text = "Версия 1.0";
            version.ForeColor = Theme.Muted;
            version.Font = Theme.Font(8F);
            version.AutoSize = true;
            version.Location = new Point(20, 16);
            bottom.Controls.Add(version);
            Label note = new Label();
            note.Text = "Работает вместе с\nMicrosoft Defender";
            note.ForeColor = Theme.Muted;
            note.Font = Theme.Font(8F);
            note.AutoSize = true;
            note.Location = new Point(20, 38);
            bottom.Controls.Add(note);
            sidebar.Controls.Add(bottom);

            Label nav = new Label();
            nav.Text = "НАВИГАЦИЯ";
            nav.ForeColor = Theme.Muted;
            nav.Font = Theme.Bold(7.5F);
            nav.AutoSize = true;
            nav.Location = new Point(20, 22);
            sidebar.Controls.Add(nav);

            string[] names = { "Проверка", "Карантин", "Журнал", "Настройки" };
            _navButtons = new Button[names.Length];
            for (int i = 0; i < names.Length; i++)
            {
                Button b = new Button();
                b.Text = "   " + names[i];
                b.Location = new Point(12, 56 + i * 46);
                b.Size = new Size(180, 40);
                b.FlatStyle = FlatStyle.Flat;
                b.FlatAppearance.BorderSize = 0;
                b.BackColor = Color.White;
                b.ForeColor = Theme.Muted;
                b.Font = Theme.Font(9.5F);
                b.TextAlign = ContentAlignment.MiddleLeft;
                b.Cursor = Cursors.Hand;
                b.Tag = i;
                b.Click += NavClick;
                sidebar.Controls.Add(b);
                _navButtons[i] = b;
            }
            SetNavSelected(0);
            return sidebar;
        }

        private StatusStrip BuildStatusStrip()
        {
            StatusStrip strip = new StatusStrip();
            strip.BackColor = Color.White;
            strip.SizingGrip = false;
            strip.ForeColor = Theme.Muted;
            ToolStripStatusLabel left = new ToolStripStatusLabel();
            left.Text = "  Mouse Antivirus 1.0 · локальная защита · не заменяет Microsoft Defender";
            left.Spring = true;
            left.TextAlign = ContentAlignment.MiddleLeft;
            _lblFooterRight = new ToolStripStatusLabel();
            _lblFooterRight.Text = "База: —";
            _lblFooterRight.TextAlign = ContentAlignment.MiddleRight;
            strip.Items.Add(left);
            strip.Items.Add(_lblFooterRight);
            return strip;
        }

        private Panel BuildScanPage()
        {
            Panel page = new Panel();
            page.Dock = DockStyle.Fill;
            page.BackColor = Theme.Background;

            TableLayoutPanel table = new TableLayoutPanel();
            table.Dock = DockStyle.Fill;
            table.ColumnCount = 1;
            table.RowCount = 3;
            table.RowStyles.Add(new RowStyle(SizeType.Absolute, 196));
            table.RowStyles.Add(new RowStyle(SizeType.Absolute, 14));
            table.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            page.Controls.Add(table);

            CardPanel top = new CardPanel();
            top.Dock = DockStyle.Fill;
            top.Margin = new Padding(0);
            table.Controls.Add(top, 0, 0);

            Label title = new Label();
            title.Text = "Проверка компьютера";
            title.Font = Theme.Bold(15F);
            title.ForeColor = Theme.Text;
            title.AutoSize = true;
            title.Location = new Point(22, 16);
            top.Controls.Add(title);

            Label desc = new Label();
            desc.Text = "Быстрая проверка охватывает рабочий стол, загрузки, документы, Temp и автозагрузку. Полная — профиль пользователя.";
            desc.Font = Theme.Font(8.5F);
            desc.ForeColor = Theme.Muted;
            desc.AutoSize = true;
            desc.Location = new Point(24, 46);
            top.Controls.Add(desc);

            FlowLayoutPanel buttons = new FlowLayoutPanel();
            buttons.Location = new Point(18, 78);
            buttons.Size = new Size(760, 42);
            buttons.WrapContents = false;
            buttons.BackColor = Color.White;
            top.Controls.Add(buttons);

            _btnQuick = Theme.MakeButton("Быстрая проверка", 170, true);
            _btnQuick.Click += delegate { StartQuick(); };
            buttons.Controls.Add(_btnQuick);

            _btnFull = Theme.MakeButton("Полная проверка", 160, false);
            _btnFull.Click += delegate { StartFull(); };
            buttons.Controls.Add(_btnFull);

            _btnFolder = Theme.MakeButton("Выбрать папку…", 150, false);
            _btnFolder.Click += delegate { StartFolder(); };
            buttons.Controls.Add(_btnFolder);

            _btnStop = Theme.MakeButton("Остановить", 110, false);
            _btnStop.ForeColor = Theme.Red;
            _btnStop.Enabled = false;
            _btnStop.Click += delegate { StopScan(); };
            buttons.Controls.Add(_btnStop);

            _progress = new ProgressBar();
            _progress.Location = new Point(24, 132);
            _progress.Size = new Size(700, 10);
            _progress.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            _progress.Style = ProgressBarStyle.Continuous;
            top.Controls.Add(_progress);

            _lblScanStatus = new Label();
            _lblScanStatus.Text = "Готов к проверке";
            _lblScanStatus.Font = Theme.Bold(9F);
            _lblScanStatus.ForeColor = Theme.Text;
            _lblScanStatus.AutoSize = true;
            _lblScanStatus.Location = new Point(24, 150);
            top.Controls.Add(_lblScanStatus);

            _lblScanCounts = new Label();
            _lblScanCounts.Text = "Опасно: 0 · Подозрительно: 0";
            _lblScanCounts.Font = Theme.Font(8.5F);
            _lblScanCounts.ForeColor = Theme.Muted;
            _lblScanCounts.AutoSize = true;
            _lblScanCounts.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _lblScanCounts.Location = new Point(700, 150);
            top.Controls.Add(_lblScanCounts);
            top.Resize += delegate
            {
                _lblScanCounts.Location = new Point(top.Width - _lblScanCounts.Width - 24, 150);
            };

            _lblScanDetail = new Label();
            _lblScanDetail.Text = "Быстрая: Desktop, Downloads, Документы, Temp, Startup";
            _lblScanDetail.Font = Theme.Font(8F);
            _lblScanDetail.ForeColor = Theme.Muted;
            _lblScanDetail.AutoSize = true;
            _lblScanDetail.Location = new Point(24, 170);
            top.Controls.Add(_lblScanDetail);

            Panel spacer = new Panel();
            spacer.Dock = DockStyle.Fill;
            table.Controls.Add(spacer, 0, 1);

            CardPanel results = new CardPanel();
            results.Dock = DockStyle.Fill;
            results.Margin = new Padding(0);
            table.Controls.Add(results, 0, 2);

            TableLayoutPanel inner = new TableLayoutPanel();
            inner.Dock = DockStyle.Fill;
            inner.ColumnCount = 1;
            inner.RowCount = 3;
            inner.RowStyles.Add(new RowStyle(SizeType.Absolute, 44));
            inner.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            inner.RowStyles.Add(new RowStyle(SizeType.Absolute, 56));
            results.Controls.Add(inner);

            Panel listHeader = new Panel();
            listHeader.Dock = DockStyle.Fill;
            listHeader.BackColor = Color.White;
            inner.Controls.Add(listHeader, 0, 0);

            Label listTitle = new Label();
            listTitle.Text = "Результаты проверки";
            listTitle.Font = Theme.Bold(10F);
            listTitle.ForeColor = Theme.Text;
            listTitle.AutoSize = true;
            listTitle.Location = new Point(16, 14);
            listHeader.Controls.Add(listTitle);

            _lblResultsCount = new Label();
            _lblResultsCount.Text = "0";
            _lblResultsCount.Font = Theme.Font(8.5F);
            _lblResultsCount.ForeColor = Theme.Muted;
            _lblResultsCount.AutoSize = true;
            _lblResultsCount.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _lblResultsCount.Location = new Point(600, 15);
            listHeader.Controls.Add(_lblResultsCount);
            listHeader.Resize += delegate
            {
                _lblResultsCount.Location = new Point(listHeader.Width - _lblResultsCount.Width - 18, 15);
            };

            _scanList = new BufferedListView();
            _scanList.Dock = DockStyle.Fill;
            _scanList.View = View.Details;
            _scanList.FullRowSelect = true;
            _scanList.MultiSelect = true;
            _scanList.HideSelection = false;
            _scanList.GridLines = false;
            _scanList.BorderStyle = BorderStyle.None;
            _scanList.Font = Theme.Font(9F);
            _scanList.BackColor = Color.White;
            _scanList.ShowItemToolTips = true;
            _scanList.Columns.Add("Файл", 420);
            _scanList.Columns.Add("Вердикт", 95);
            _scanList.Columns.Add("Угроза", 210);
            _scanList.Columns.Add("Балл", 55);
            _scanList.Columns.Add("Действие", 140);
            _scanList.DoubleClick += delegate { ShowDetails(); };
            _scanList.Resize += delegate
            {
                if (_scanList.Columns.Count > 0)
                    _scanList.Columns[0].Width = Math.Max(260,
                        _scanList.ClientSize.Width - 95 - 210 - 55 - 140 - 4);
            };
            inner.Controls.Add(_scanList, 0, 1);

            Panel listBottom = new Panel();
            listBottom.Dock = DockStyle.Fill;
            listBottom.BackColor = Color.White;
            inner.Controls.Add(listBottom, 0, 2);

            Button quarantineBtn = Theme.MakeButton("В карантин", 130, true);
            quarantineBtn.Location = new Point(16, 9);
            quarantineBtn.Click += delegate { QuarantineSelected(); };
            listBottom.Controls.Add(quarantineBtn);

            Button detailsBtn = Theme.MakeButton("Подробнее", 110, false);
            detailsBtn.Location = new Point(155, 9);
            detailsBtn.Click += delegate { ShowDetails(); };
            listBottom.Controls.Add(detailsBtn);

            Button openBtn = Theme.MakeButton("Открыть папку", 130, false);
            openBtn.Location = new Point(274, 9);
            openBtn.Click += delegate { OpenSelected(); };
            listBottom.Controls.Add(openBtn);

            Button exportBtn = Theme.MakeButton("Экспорт отчёта", 140, false);
            exportBtn.Location = new Point(413, 9);
            exportBtn.Click += delegate { ExportReport(); };
            listBottom.Controls.Add(exportBtn);

            return page;
        }

        private Panel BuildQuarantinePage()
        {
            Panel page = new Panel();
            page.Dock = DockStyle.Fill;
            page.BackColor = Theme.Background;

            TableLayoutPanel table = new TableLayoutPanel();
            table.Dock = DockStyle.Fill;
            table.ColumnCount = 1;
            table.RowCount = 3;
            table.RowStyles.Add(new RowStyle(SizeType.Absolute, 104));
            table.RowStyles.Add(new RowStyle(SizeType.Absolute, 14));
            table.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            page.Controls.Add(table);

            CardPanel top = new CardPanel();
            top.Dock = DockStyle.Fill;
            top.Margin = new Padding(0);
            table.Controls.Add(top, 0, 0);

            Label title = new Label();
            title.Text = "Карантин";
            title.Font = Theme.Bold(15F);
            title.ForeColor = Theme.Text;
            title.AutoSize = true;
            title.Location = new Point(22, 16);
            top.Controls.Add(title);

            Label desc = new Label();
            desc.Text = "Файлы шифруются (AES-256 + HMAC, ключ защищён DPAPI) и не могут быть запущены. Восстанавливайте только доверенные файлы.";
            desc.Font = Theme.Font(8.5F);
            desc.ForeColor = Theme.Muted;
            desc.AutoSize = true;
            desc.Location = new Point(24, 48);
            top.Controls.Add(desc);

            Label path = new Label();
            path.Text = "Папка: " + _quarantine.QuarantineDir;
            path.Font = Theme.Font(8F);
            path.ForeColor = Theme.Muted;
            path.AutoSize = true;
            path.Location = new Point(24, 72);
            top.Controls.Add(path);

            Panel spacer = new Panel();
            spacer.Dock = DockStyle.Fill;
            table.Controls.Add(spacer, 0, 1);

            CardPanel card = new CardPanel();
            card.Dock = DockStyle.Fill;
            card.Margin = new Padding(0);
            table.Controls.Add(card, 0, 2);

            TableLayoutPanel inner = new TableLayoutPanel();
            inner.Dock = DockStyle.Fill;
            inner.ColumnCount = 1;
            inner.RowCount = 3;
            inner.RowStyles.Add(new RowStyle(SizeType.Absolute, 44));
            inner.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            inner.RowStyles.Add(new RowStyle(SizeType.Absolute, 56));
            card.Controls.Add(inner);

            Panel header = new Panel();
            header.Dock = DockStyle.Fill;
            header.BackColor = Color.White;
            inner.Controls.Add(header, 0, 0);

            Label headerTitle = new Label();
            headerTitle.Text = "Помещённые файлы";
            headerTitle.Font = Theme.Bold(10F);
            headerTitle.ForeColor = Theme.Text;
            headerTitle.AutoSize = true;
            headerTitle.Location = new Point(16, 14);
            header.Controls.Add(headerTitle);

            _lblQuarantineCount = new Label();
            _lblQuarantineCount.Text = "0";
            _lblQuarantineCount.Font = Theme.Font(8.5F);
            _lblQuarantineCount.ForeColor = Theme.Muted;
            _lblQuarantineCount.AutoSize = true;
            _lblQuarantineCount.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _lblQuarantineCount.Location = new Point(600, 15);
            header.Controls.Add(_lblQuarantineCount);
            header.Resize += delegate
            {
                _lblQuarantineCount.Location = new Point(header.Width - _lblQuarantineCount.Width - 18, 15);
            };

            _quarantineList = new BufferedListView();
            _quarantineList.Dock = DockStyle.Fill;
            _quarantineList.View = View.Details;
            _quarantineList.FullRowSelect = true;
            _quarantineList.HideSelection = false;
            _quarantineList.GridLines = false;
            _quarantineList.BorderStyle = BorderStyle.None;
            _quarantineList.Font = Theme.Font(9F);
            _quarantineList.BackColor = Color.White;
            _quarantineList.Columns.Add("Дата", 135);
            _quarantineList.Columns.Add("Файл", 210);
            _quarantineList.Columns.Add("Угроза", 210);
            _quarantineList.Columns.Add("Исходный путь", 430);
            _quarantineList.Columns.Add("Размер", 80);
            _quarantineList.DoubleClick += delegate { OpenQuarantineFolder(); };
            _quarantineList.Resize += delegate
            {
                if (_quarantineList.Columns.Count > 0)
                    _quarantineList.Columns[3].Width = Math.Max(220,
                        _quarantineList.ClientSize.Width - 135 - 210 - 210 - 80 - 4);
            };
            inner.Controls.Add(_quarantineList, 0, 1);

            Panel bottom = new Panel();
            bottom.Dock = DockStyle.Fill;
            bottom.BackColor = Color.White;
            inner.Controls.Add(bottom, 0, 2);

            Button restore = Theme.MakeButton("Восстановить", 150, true);
            restore.Location = new Point(16, 9);
            restore.Click += delegate { RestoreSelected(); };
            bottom.Controls.Add(restore);

            Button delete = Theme.MakeButton("Удалить навсегда", 160, false);
            delete.ForeColor = Theme.Red;
            delete.Location = new Point(176, 9);
            delete.Click += delegate { DeleteSelected(); };
            bottom.Controls.Add(delete);

            Button refresh = Theme.MakeButton("Обновить", 110, false);
            refresh.Location = new Point(346, 9);
            refresh.Click += delegate { RefreshQuarantine(); };
            bottom.Controls.Add(refresh);

            Button open = Theme.MakeButton("Открыть папку", 140, false);
            open.Location = new Point(466, 9);
            open.Click += delegate { OpenQuarantineFolder(); };
            bottom.Controls.Add(open);

            return page;
        }

        private Panel BuildLogPage()
        {
            Panel page = new Panel();
            page.Dock = DockStyle.Fill;
            page.BackColor = Theme.Background;

            TableLayoutPanel table = new TableLayoutPanel();
            table.Dock = DockStyle.Fill;
            table.ColumnCount = 1;
            table.RowCount = 3;
            table.RowStyles.Add(new RowStyle(SizeType.Absolute, 132));
            table.RowStyles.Add(new RowStyle(SizeType.Absolute, 14));
            table.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            page.Controls.Add(table);

            CardPanel top = new CardPanel();
            top.Dock = DockStyle.Fill;
            top.Margin = new Padding(0);
            table.Controls.Add(top, 0, 0);

            Label title = new Label();
            title.Text = "Журнал событий";
            title.Font = Theme.Bold(15F);
            title.ForeColor = Theme.Text;
            title.AutoSize = true;
            title.Location = new Point(22, 16);
            top.Controls.Add(title);

            Label desc = new Label();
            desc.Text = "Проверки, обнаружения, карантин и ошибки. Журнал хранится локально.";
            desc.Font = Theme.Font(8.5F);
            desc.ForeColor = Theme.Muted;
            desc.AutoSize = true;
            desc.Location = new Point(24, 48);
            top.Controls.Add(desc);

            Button refresh = Theme.MakeButton("Обновить", 105, false);
            refresh.Location = new Point(22, 70);
            refresh.Click += delegate { LoadLogs(); };
            top.Controls.Add(refresh);

            Button open = Theme.MakeButton("Открыть папку", 140, false);
            open.Location = new Point(137, 70);
            open.Click += delegate { OpenDataFolder(); };
            top.Controls.Add(open);

            Button clear = Theme.MakeButton("Очистить", 105, false);
            clear.Location = new Point(287, 70);
            clear.ForeColor = Theme.Red;
            clear.Click += delegate { ClearLogs(); };
            top.Controls.Add(clear);

            Panel spacer = new Panel();
            spacer.Dock = DockStyle.Fill;
            table.Controls.Add(spacer, 0, 1);

            CardPanel card = new CardPanel();
            card.Dock = DockStyle.Fill;
            card.Margin = new Padding(0);
            table.Controls.Add(card, 0, 2);

            _logBox = new RichTextBox();
            _logBox.Dock = DockStyle.Fill;
            _logBox.BorderStyle = BorderStyle.None;
            _logBox.BackColor = Color.White;
            _logBox.ForeColor = Theme.Text;
            _logBox.Font = new Font("Consolas", 9F);
            _logBox.ReadOnly = true;
            _logBox.WordWrap = false;
            _logBox.DetectUrls = false;
            _logBox.ScrollBars = RichTextBoxScrollBars.Both;
            card.Controls.Add(_logBox);
            return page;
        }

        private Panel BuildSettingsPage()
        {
            Panel page = new Panel();
            page.Dock = DockStyle.Fill;
            page.BackColor = Theme.Background;

            Panel scroll = new Panel();
            scroll.Dock = DockStyle.Fill;
            scroll.AutoScroll = true;
            scroll.BackColor = Theme.Background;
            page.Controls.Add(scroll);

            FlowLayoutPanel flow = new FlowLayoutPanel();
            flow.Dock = DockStyle.Top;
            flow.FlowDirection = FlowDirection.TopDown;
            flow.WrapContents = false;
            flow.AutoSize = true;
            flow.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            flow.Padding = new Padding(0);
            flow.BackColor = Theme.Background;
            scroll.Controls.Add(flow);

            GroupBox protection = new GroupBox();
            protection.Text = "Защита";
            protection.Font = Theme.Bold(9.5F);
            protection.ForeColor = Theme.Text;
            protection.Size = new Size(760, 214);
            protection.Margin = new Padding(0, 0, 0, 12);
            flow.Controls.Add(protection);

            _chkRealtime = new CheckBox();
            _chkRealtime.Text = "Защита в реальном времени (Desktop, Downloads, Temp, Startup)";
            _chkRealtime.Font = Theme.Font(9F);
            _chkRealtime.AutoSize = true;
            _chkRealtime.Location = new Point(16, 28);
            protection.Controls.Add(_chkRealtime);

            _chkAutoSig = new CheckBox();
            _chkAutoSig.Text = "Автоматически отправлять в карантин совпадения с базой сигнатур";
            _chkAutoSig.Font = Theme.Font(9F);
            _chkAutoSig.AutoSize = true;
            _chkAutoSig.Location = new Point(16, 56);
            protection.Controls.Add(_chkAutoSig);

            _chkAutoHeur = new CheckBox();
            _chkAutoHeur.Text = "Автоматически отправлять в карантин эвристические срабатывания";
            _chkAutoHeur.Font = Theme.Font(9F);
            _chkAutoHeur.AutoSize = true;
            _chkAutoHeur.Location = new Point(16, 84);
            protection.Controls.Add(_chkAutoHeur);

            Label warning = new Label();
            warning.Text = "Не рекомендуется: эвристика может давать ложные срабатывания. По умолчанию такие файлы только показываются.";
            warning.Font = Theme.Font(8F);
            warning.ForeColor = Theme.Muted;
            warning.AutoSize = true;
            warning.Location = new Point(36, 106);
            protection.Controls.Add(warning);

            _chkStartup = new CheckBox();
            _chkStartup.Text = "Запускать при входе в систему (свёрнуто в трей)";
            _chkStartup.Font = Theme.Font(9F);
            _chkStartup.AutoSize = true;
            _chkStartup.Location = new Point(16, 134);
            protection.Controls.Add(_chkStartup);

            Label protectionNote = new Label();
            protectionNote.Text = "Real-time использует FileSystemWatcher и проверяет только новые/изменённые файлы. Это не драйвер и не замена Defender.";
            protectionNote.Font = Theme.Font(8F);
            protectionNote.ForeColor = Theme.Muted;
            protectionNote.AutoSize = true;
            protectionNote.Location = new Point(16, 166);
            protection.Controls.Add(protectionNote);

            GroupBox scan = new GroupBox();
            scan.Text = "Сканирование";
            scan.Font = Theme.Bold(9.5F);
            scan.ForeColor = Theme.Text;
            scan.Size = new Size(760, 142);
            scan.Margin = new Padding(0, 0, 0, 12);
            flow.Controls.Add(scan);

            _chkHeuristics = new CheckBox();
            _chkHeuristics.Text = "Включить эвристический анализ (сценарии, PE-маскировка, автозапуск)";
            _chkHeuristics.Font = Theme.Font(9F);
            _chkHeuristics.AutoSize = true;
            _chkHeuristics.Location = new Point(16, 28);
            scan.Controls.Add(_chkHeuristics);

            Label sizeLabel = new Label();
            sizeLabel.Text = "Максимальный размер файла для SHA-256:";
            sizeLabel.Font = Theme.Font(9F);
            sizeLabel.AutoSize = true;
            sizeLabel.Location = new Point(16, 64);
            scan.Controls.Add(sizeLabel);

            _numMax = new NumericUpDown();
            _numMax.Minimum = 1;
            _numMax.Maximum = 1024;
            _numMax.Value = 64;
            _numMax.Location = new Point(310, 62);
            _numMax.Width = 80;
            scan.Controls.Add(_numMax);

            Label mb = new Label();
            mb.Text = "МБ";
            mb.Font = Theme.Font(9F);
            mb.AutoSize = true;
            mb.Location = new Point(396, 64);
            scan.Controls.Add(mb);

            Label scanNote = new Label();
            scanNote.Text = "Файлы больше лимита проверяются только эвристикой. Архивы внутри не распаковываются.";
            scanNote.Font = Theme.Font(8F);
            scanNote.ForeColor = Theme.Muted;
            scanNote.AutoSize = true;
            scanNote.Location = new Point(16, 102);
            scan.Controls.Add(scanNote);

            GroupBox exclusions = new GroupBox();
            exclusions.Text = "Исключения";
            exclusions.Font = Theme.Bold(9.5F);
            exclusions.ForeColor = Theme.Text;
            exclusions.Size = new Size(760, 238);
            exclusions.Margin = new Padding(0, 0, 0, 12);
            flow.Controls.Add(exclusions);

            _lstExclusions = new ListBox();
            _lstExclusions.Location = new Point(16, 26);
            _lstExclusions.Size = new Size(720, 118);
            _lstExclusions.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            _lstExclusions.HorizontalScrollbar = true;
            _lstExclusions.Font = Theme.Font(8F);
            exclusions.Controls.Add(_lstExclusions);

            Button add = Theme.MakeButton("Добавить папку…", 160, false);
            add.Location = new Point(16, 154);
            add.Click += delegate { AddExclusion(); };
            exclusions.Controls.Add(add);

            Button remove = Theme.MakeButton("Удалить", 110, false);
            remove.Location = new Point(186, 154);
            remove.Click += delegate { RemoveExclusion(); };
            exclusions.Controls.Add(remove);

            Label exclNote = new Label();
            exclNote.Text = "Исключения уменьшают нагрузку, но создают слепую зону. Не добавляйте сюда папки с загрузками.";
            exclNote.Font = Theme.Font(8F);
            exclNote.ForeColor = Theme.Muted;
            exclNote.AutoSize = true;
            exclNote.Location = new Point(16, 202);
            exclusions.Controls.Add(exclNote);

            GroupBox about = new GroupBox();
            about.Text = "О программе";
            about.Font = Theme.Bold(9.5F);
            about.ForeColor = Theme.Text;
            about.Size = new Size(760, 196);
            about.Margin = new Padding(0, 0, 0, 12);
            flow.Controls.Add(about);

            _lblAboutVersion = new Label();
            _lblAboutVersion.AutoSize = true;
            _lblAboutVersion.Font = Theme.Font(8.5F);
            _lblAboutVersion.Location = new Point(16, 26);
            about.Controls.Add(_lblAboutVersion);

            _lblAboutDb = new Label();
            _lblAboutDb.AutoSize = true;
            _lblAboutDb.Font = Theme.Font(8.5F);
            _lblAboutDb.Location = new Point(16, 50);
            about.Controls.Add(_lblAboutDb);

            _lblAboutMode = new Label();
            _lblAboutMode.AutoSize = true;
            _lblAboutMode.Font = Theme.Font(8.5F);
            _lblAboutMode.Location = new Point(16, 74);
            about.Controls.Add(_lblAboutMode);

            _lblAboutLimits = new Label();
            _lblAboutLimits.AutoSize = true;
            _lblAboutLimits.MaximumSize = new Size(710, 0);
            _lblAboutLimits.Font = Theme.Font(8F);
            _lblAboutLimits.ForeColor = Theme.Muted;
            _lblAboutLimits.Location = new Point(16, 102);
            about.Controls.Add(_lblAboutLimits);

            Panel actions = new Panel();
            actions.Size = new Size(760, 52);
            actions.Margin = new Padding(0);
            actions.BackColor = Theme.Background;
            flow.Controls.Add(actions);

            Button save = Theme.MakeButton("Сохранить настройки", 190, true);
            save.Location = new Point(0, 4);
            save.Click += delegate { SaveSettings(); };
            actions.Controls.Add(save);

            Button import = Theme.MakeButton("Импортировать базу…", 180, false);
            import.Location = new Point(202, 4);
            import.Click += delegate { ImportSignatures(); };
            actions.Controls.Add(import);

            Button data = Theme.MakeButton("Папка данных", 140, false);
            data.Location = new Point(394, 4);
            data.Click += delegate { OpenDataFolder(); };
            actions.Controls.Add(data);

            scroll.Resize += delegate
            {
                int width = Math.Max(640, scroll.ClientSize.Width - 8);
                foreach (Control c in flow.Controls) c.Width = width;
                foreach (Control c in flow.Controls)
                {
                    foreach (Control child in c.Controls)
                    {
                        if (child is ListBox && child.Anchor == (AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right))
                            child.Width = c.Width - 40;
                    }
                }
            };

            return page;
        }

        private void LoadInitialState()
        {
            _chkRealtime.Checked = _config.RealtimeProtection;
            _chkAutoSig.Checked = _config.AutoQuarantineSignatures;
            _chkAutoHeur.Checked = _config.AutoQuarantineHeuristics;
            _chkHeuristics.Checked = _config.EnableHeuristics;
            _chkStartup.Checked = StartupManager.IsEnabled();
            _numMax.Value = Math.Max(_numMax.Minimum, Math.Min(_numMax.Maximum, _config.MaxFileSizeMb));
            _lstExclusions.Items.Clear();
            foreach (string exclusion in _config.Exclusions) _lstExclusions.Items.Add(exclusion);

            RefreshQuarantine();
            LoadLogs();
            UpdateAbout();
            UpdateStatus();
            if (!String.IsNullOrEmpty(_signatures.LastError))
                Logger.Warn(_signatures.LastError);
        }

        private void CreateTray()
        {
            _tray = new NotifyIcon();
            try { _tray.Icon = Icon; }
            catch { _tray.Icon = SystemIcons.Application; }
            _tray.Text = "Mouse Antivirus";
            _tray.Visible = true;
            _tray.DoubleClick += delegate { ShowFromTray(); };
            _tray.BalloonTipClicked += delegate { ShowFromTray(); };

            ContextMenuStrip menu = new ContextMenuStrip();
            ToolStripMenuItem open = new ToolStripMenuItem("Открыть Mouse Antivirus");
            open.Click += delegate { ShowFromTray(); };
            menu.Items.Add(open);

            ToolStripMenuItem quick = new ToolStripMenuItem("Быстрая проверка");
            quick.Click += delegate { ShowFromTray(); StartQuick(); };
            menu.Items.Add(quick);
            menu.Items.Add(new ToolStripSeparator());

            _miRealtime = new ToolStripMenuItem("Защита в реальном времени");
            _miRealtime.CheckOnClick = false;
            _miRealtime.Click += delegate { ToggleRealtime(); };
            menu.Items.Add(_miRealtime);
            menu.Items.Add(new ToolStripSeparator());

            ToolStripMenuItem exit = new ToolStripMenuItem("Выход");
            exit.Click += delegate { ExitApp(); };
            menu.Items.Add(exit);
            _tray.ContextMenuStrip = menu;
        }

        protected override void OnShown(EventArgs e)
        {
            base.OnShown(e);
            if (_config.RealtimeProtection) StartRealtime();
            UpdateStatus();
            if (_startHidden)
            {
                Hide();
                ShowInTaskbar = false;
                ShowBalloon("Mouse Antivirus", "Защита запущена в фоне. Значок щита — в области уведомлений.");
            }
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (!_exiting && e.CloseReason == CloseReason.UserClosing && _config.MinimizeToTray)
            {
                e.Cancel = true;
                Hide();
                ShowInTaskbar = false;
                if (!_hideBalloonShown)
                {
                    _hideBalloonShown = true;
                    ShowBalloon("Mouse Antivirus", "Свёрнуто в трей. Защита продолжает работать.");
                }
                return;
            }
            if (e.CloseReason == CloseReason.WindowsShutDown || e.CloseReason == CloseReason.TaskManagerClosing)
                _exiting = true;

            if (_cts != null)
            {
                try { _cts.Cancel(); }
                catch { }
            }
            if (_realtime != null)
            {
                _realtime.Dispose();
                _realtime = null;
            }
            if (_tray != null)
            {
                _tray.Visible = false;
                _tray.Dispose();
                _tray = null;
            }
            base.OnFormClosing(e);
        }

        private void ShowFromTray()
        {
            ShowInTaskbar = true;
            Show();
            WindowState = FormWindowState.Normal;
            Activate();
            BringToFront();
        }

        private void ExitApp()
        {
            _exiting = true;
            Close();
        }

        private void NavClick(object sender, EventArgs e)
        {
            Button b = sender as Button;
            if (b == null) return;
            int index = (int)b.Tag;
            _pageScan.Visible = index == 0;
            _pageQuarantine.Visible = index == 1;
            _pageLog.Visible = index == 2;
            _pageSettings.Visible = index == 3;
            SetNavSelected(index);
            if (index == 1) RefreshQuarantine();
            if (index == 2) LoadLogs();
            if (index == 3) UpdateAbout();
        }

        private void SetNavSelected(int index)
        {
            for (int i = 0; i < _navButtons.Length; i++)
            {
                Button b = _navButtons[i];
                if (i == index)
                {
                    b.BackColor = Theme.AccentSoft;
                    b.ForeColor = Theme.Accent;
                    b.Font = Theme.Bold(9.5F);
                }
                else
                {
                    b.BackColor = Color.White;
                    b.ForeColor = Theme.Muted;
                    b.Font = Theme.Font(9.5F);
                }
            }
        }

        private void StartRealtime()
        {
            if (_realtime != null && _realtime.IsRunning) return;
            if (_realtime == null)
                _realtime = new RealtimeProtection(_engine, _config, _quarantine, OnRealtimeThreat);
            _realtime.Start();
            UpdateStatus();
        }

        private void StopRealtime()
        {
            if (_realtime != null)
            {
                _realtime.Dispose();
                _realtime = null;
            }
            UpdateStatus();
        }

        private void ToggleRealtime()
        {
            _config.RealtimeProtection = !_config.RealtimeProtection;
            _chkRealtime.Checked = _config.RealtimeProtection;
            if (_config.RealtimeProtection) StartRealtime();
            else StopRealtime();
            try { _config.Save(); }
            catch (Exception ex) { MessageBox.Show(ex.Message, "Настройки", MessageBoxButtons.OK, MessageBoxIcon.Warning); }
            UpdateStatus();
        }

        private void StartQuick()
        {
            if (_scanning) return;
            RunScanAsync(ScanLocations.Quick());
        }

        private void StartFull()
        {
            if (_scanning) return;
            DialogResult answer = MessageBox.Show(
                "Полная проверка профиля пользователя может занять несколько минут. Продолжить?",
                "Mouse Antivirus", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
            if (answer != DialogResult.Yes) return;
            RunScanAsync(ScanLocations.Full());
        }

        private void StartFolder()
        {
            if (_scanning) return;
            using (FolderBrowserDialog dialog = new FolderBrowserDialog())
            {
                dialog.Description = "Выберите папку для проверки";
                dialog.ShowNewFolderButton = false;
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                List<string> roots = new List<string>();
                roots.Add(dialog.SelectedPath);
                RunScanAsync(roots);
            }
        }

        private void StopScan()
        {
            if (_cts == null) return;
            try { _cts.Cancel(); }
            catch { }
            _lblScanStatus.Text = "Останавливаем проверку…";
        }

        private async void RunScanAsync(List<string> roots)
        {
            if (_scanning) return;
            if (roots == null || roots.Count == 0)
            {
                MessageBox.Show("Нет доступных папок для проверки.", "Mouse Antivirus",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            _scanning = true;
            _lastReport = null;
            _detections.Clear();
            _scanList.Items.Clear();
            _lblResultsCount.Text = "0";
            _lblScanCounts.Text = "Опасно: 0 · Подозрительно: 0";
            _lblScanStatus.Text = "Подготовка к проверке…";
            _lblScanDetail.Text = String.Join(" · ", roots.ToArray());
            SetScanningUi(true);
            _cts = new CancellationTokenSource();

            ScanOptions options = new ScanOptions();
            options.EnableHeuristics = _config.EnableHeuristics;
            options.MaxFileSizeMb = _config.MaxFileSizeMb;
            options.Exclusions = new List<string>(_config.Exclusions);

            Progress<ScanProgress> progress = new Progress<ScanProgress>(UpdateProgress);
            Progress<ScanResult> detection = new Progress<ScanResult>(AddDetection);
            List<string> rootsCopy = new List<string>(roots);
            CancellationToken token = _cts.Token;

            try
            {
                _progress.Style = ProgressBarStyle.Marquee;
                _progress.MarqueeAnimationSpeed = 25;
                ScanReport report = await Task.Run(delegate
                {
                    return _engine.ScanPaths(rootsCopy, options, progress, detection, token);
                });
                _lastReport = report;
                _progress.Style = ProgressBarStyle.Continuous;
                _progress.Value = report.Cancelled ? 0 : 100;
                _lblScanStatus.Text = report.Cancelled ? "Проверка остановлена" : "Проверка завершена";
                _lblScanDetail.Text = String.Format("Файлов: {0:N0} · ошибок: {1} · пропущено: {2} · время: {3:F1} с",
                    report.FilesScanned, report.Errors, report.Skipped, report.DurationSeconds);
                _lblScanCounts.Text = String.Format("Опасно: {0} · Подозрительно: {1}", report.Threats, report.Suspicious);
                _config.LastScanAt = DateTime.Now;
                try { _config.Save(); }
                catch { }
                UpdateStatus();
                LoadLogs();
                if (report.Threats > 0)
                {
                    ShowBalloon("Проверка завершена",
                        String.Format("Обнаружено опасно: {0}, подозрительно: {1}.", report.Threats, report.Suspicious));
                }
            }
            catch (OperationCanceledException)
            {
                _lblScanStatus.Text = "Проверка остановлена";
            }
            catch (Exception ex)
            {
                _lblScanStatus.Text = "Ошибка проверки";
                _lblScanDetail.Text = ex.Message;
                Logger.Error("GUI scan: " + ex);
                MessageBox.Show("Ошибка проверки: " + ex.Message, "Mouse Antivirus",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally
            {
                _scanning = false;
                SetScanningUi(false);
                if (_cts != null)
                {
                    _cts.Dispose();
                    _cts = null;
                }
            }
        }

        private void SetScanningUi(bool scanning)
        {
            _btnQuick.Enabled = !scanning;
            _btnFull.Enabled = !scanning;
            _btnFolder.Enabled = !scanning;
            _btnStop.Enabled = scanning;
            if (!scanning)
            {
                _progress.Style = ProgressBarStyle.Continuous;
                if (_progress.Value < 100) _progress.Value = 0;
            }
        }

        private void UpdateProgress(ScanProgress p)
        {
            if (p == null) return;
            if (p.FilesScanned == 0)
                _lblScanStatus.Text = "Сканирование папок…";
            else
                _lblScanStatus.Text = String.Format("Проверено: {0:N0} файлов", p.FilesScanned);
            if (!String.IsNullOrEmpty(p.CurrentPath))
                _lblScanDetail.Text = Theme.Shorten(p.CurrentPath, 135);
            _lblScanCounts.Text = String.Format("Опасно: {0} · Подозрительно: {1}", p.Threats, p.Suspicious);
        }

        private void AddDetection(ScanResult result)
        {
            if (result == null) return;
            ListViewItem item = new ListViewItem(result.FileName);
            item.SubItems.Add(result.VerdictText);
            item.SubItems.Add(result.ThreatName);
            item.SubItems.Add(result.Score.ToString());
            item.SubItems.Add(String.IsNullOrEmpty(result.Action) ? "Обнаружено" : result.Action);
            item.Tag = result;
            item.ToolTipText = result.FilePath + Environment.NewLine + result.ReasonsText;
            if (result.Verdict == Verdict.Malicious) item.ForeColor = Theme.Red;
            else if (result.Verdict == Verdict.Suspicious) item.ForeColor = Theme.Orange;
            _scanList.Items.Add(item);
            _detections.Add(result);
            _lblResultsCount.Text = String.Format("{0} результат(ов)", _detections.Count);
            UpdateCounts();
        }

        private void UpdateCounts()
        {
            int bad = 0;
            int suspicious = 0;
            foreach (ScanResult r in _detections)
            {
                if (r.Verdict == Verdict.Malicious) bad++;
                else if (r.Verdict == Verdict.Suspicious) suspicious++;
            }
            _lblScanCounts.Text = String.Format("Опасно: {0} · Подозрительно: {1}", bad, suspicious);
        }

        private void QuarantineSelected()
        {
            if (_scanList.SelectedItems.Count == 0)
            {
                MessageBox.Show("Выберите файл в результатах проверки.", "Карантин",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            List<ScanResult> selected = new List<ScanResult>();
            foreach (ListViewItem item in _scanList.SelectedItems)
            {
                ScanResult r = item.Tag as ScanResult;
                if (r != null && r.Action != "В карантине") selected.Add(r);
            }
            if (selected.Count == 0)
            {
                MessageBox.Show("Выбранные файлы уже находятся в карантине.", "Карантин",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            DialogResult answer = MessageBox.Show(
                String.Format("Переместить в карантин {0} файл(ов)? Файлы будут зашифрованы, исходные копии удалены.", selected.Count),
                "Подтверждение", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
            if (answer != DialogResult.Yes) return;

            int ok = 0;
            List<string> errors = new List<string>();
            foreach (ScanResult r in selected)
            {
                QuarantineEntry entry;
                string error;
                if (_quarantine.Quarantine(r, out entry, out error))
                {
                    r.Action = "В карантине";
                    ok++;
                    foreach (ListViewItem item in _scanList.Items)
                    {
                        if (Object.ReferenceEquals(item.Tag, r))
                        {
                            item.SubItems[4].Text = "В карантине";
                            item.ForeColor = Theme.Muted;
                        }
                    }
                }
                else
                {
                    errors.Add(r.FileName + ": " + error);
                }
            }
            RefreshQuarantine();
            LoadLogs();
            string message = String.Format("В карантин отправлено: {0}.", ok);
            if (errors.Count > 0)
            {
                message += Environment.NewLine + "Ошибки:" + Environment.NewLine +
                    String.Join(Environment.NewLine, errors.ToArray());
            }
            MessageBox.Show(message, "Карантин", MessageBoxButtons.OK,
                errors.Count > 0 ? MessageBoxIcon.Warning : MessageBoxIcon.Information);
        }

        private ScanResult GetSelectedResult()
        {
            if (_scanList.SelectedItems.Count == 0) return null;
            return _scanList.SelectedItems[0].Tag as ScanResult;
        }

        private void ShowDetails()
        {
            ScanResult r = GetSelectedResult();
            if (r == null)
            {
                MessageBox.Show("Выберите строку с результатом.", "Детали",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("Файл: " + r.FilePath);
            sb.AppendLine("Размер: " + Theme.SizeText(r.Size));
            sb.AppendLine("Вердикт: " + r.VerdictText + " (балл " + r.Score + ")");
            sb.AppendLine("Угроза: " + r.ThreatName);
            sb.AppendLine("Источник: " + (r.DetectionSource == "Signature" ? "сигнатура" : "эвристика"));
            sb.AppendLine("SHA-256: " + (String.IsNullOrEmpty(r.Sha256) ? "не вычислялся" : r.Sha256));
            sb.AppendLine("Действие: " + (String.IsNullOrEmpty(r.Action) ? "обнаружено" : r.Action));
            sb.AppendLine();
            sb.AppendLine("Причины:");
            sb.AppendLine(String.IsNullOrEmpty(r.ReasonsText) ? "—" : r.ReasonsText);
            sb.AppendLine();
            sb.AppendLine("Рекомендация: не запускайте файл. Если он не нужен — оставьте в карантине; если уверены — восстановите и проверьте у нескольких движков.");
            MessageBox.Show(sb.ToString(), "Детали обнаружения", MessageBoxButtons.OK,
                r.Verdict == Verdict.Malicious ? MessageBoxIcon.Warning : MessageBoxIcon.Information);
        }

        private void OpenSelected()
        {
            ScanResult r = GetSelectedResult();
            if (r == null)
            {
                OpenDataFolder();
                return;
            }
            if (r.Action == "В карантине")
            {
                OpenQuarantineFolder();
                return;
            }
            OpenPath(r.FilePath);
        }

        private static void OpenPath(string path)
        {
            try
            {
                if (File.Exists(path))
                    Process.Start("explorer.exe", "/select,\"" + path + "\"");
                else if (Directory.Exists(path))
                    Process.Start("explorer.exe", "\"" + path + "\"");
                else
                {
                    string dir = Path.GetDirectoryName(path);
                    if (!String.IsNullOrEmpty(dir) && Directory.Exists(dir))
                        Process.Start("explorer.exe", "\"" + dir + "\"");
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show("Не удалось открыть папку: " + ex.Message, "Mouse Antivirus",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        private void ExportReport()
        {
            if (_lastReport == null && _detections.Count == 0)
            {
                MessageBox.Show("Пока нет результатов для экспорта.", "Экспорт",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            using (SaveFileDialog dialog = new SaveFileDialog())
            {
                dialog.Title = "Экспорт отчёта";
                dialog.Filter = "JSON (*.json)|*.json|CSV (*.csv)|*.csv";
                dialog.InitialDirectory = AppPaths.ReportsDir;
                dialog.FileName = "mouse-antivirus-scan-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".json";
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                try
                {
                    if (dialog.FileName.EndsWith(".csv", StringComparison.OrdinalIgnoreCase))
                        File.WriteAllText(dialog.FileName, BuildCsv(), new UTF8Encoding(true));
                    else
                        File.WriteAllText(dialog.FileName, JsonHelper.Serialize(BuildReportForExport()), new UTF8Encoding(false));
                    MessageBox.Show("Отчёт сохранён:\n" + dialog.FileName, "Экспорт",
                        MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
                catch (Exception ex)
                {
                    MessageBox.Show("Не удалось сохранить отчёт: " + ex.Message, "Экспорт",
                        MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
            }
        }

        private ScanReport BuildReportForExport()
        {
            if (_lastReport != null) return _lastReport;
            ScanReport report = new ScanReport();
            report.Started = DateTime.Now;
            report.Finished = DateTime.Now;
            report.FilesScanned = 0;
            report.Results = new List<ScanResult>(_detections);
            report.SignatureVersion = _signatures.Version;
            foreach (ScanResult r in _detections)
            {
                if (r.Verdict == Verdict.Malicious) report.Threats++;
                else if (r.Verdict == Verdict.Suspicious) report.Suspicious++;
            }
            return report;
        }

        private string BuildCsv()
        {
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("File,Verdict,Threat,Score,Action,SHA256,Reasons");
            foreach (ScanResult r in _detections)
            {
                sb.Append(Csv(r.FilePath)).Append(',');
                sb.Append(Csv(r.VerdictText)).Append(',');
                sb.Append(Csv(r.ThreatName)).Append(',');
                sb.Append(r.Score).Append(',');
                sb.Append(Csv(r.Action)).Append(',');
                sb.Append(Csv(r.Sha256)).Append(',');
                sb.AppendLine(Csv(r.ReasonsText));
            }
            return sb.ToString();
        }

        private static string Csv(string value)
        {
            if (value == null) return "\"\"";
            return "\"" + value.Replace("\"", "\"\"") + "\"";
        }

        private void RefreshQuarantine()
        {
            if (_quarantineList == null) return;
            _quarantineList.Items.Clear();
            List<QuarantineEntry> entries = _quarantine.List();
            foreach (QuarantineEntry entry in entries)
            {
                ListViewItem item = new ListViewItem(entry.QuarantinedAt.ToString("dd.MM.yyyy HH:mm"));
                item.SubItems.Add(entry.FileName);
                item.SubItems.Add(entry.ThreatName);
                item.SubItems.Add(entry.OriginalPath);
                item.SubItems.Add(Theme.SizeText(entry.Size));
                item.Tag = entry;
                _quarantineList.Items.Add(item);
            }
            _lblQuarantineCount.Text = entries.Count + " файл(ов)";
        }

        private QuarantineEntry GetSelectedQuarantine()
        {
            if (_quarantineList.SelectedItems.Count == 0) return null;
            return _quarantineList.SelectedItems[0].Tag as QuarantineEntry;
        }

        private void RestoreSelected()
        {
            QuarantineEntry entry = GetSelectedQuarantine();
            if (entry == null)
            {
                MessageBox.Show("Выберите файл в карантине.", "Карантин",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            DialogResult answer = MessageBox.Show(
                "Восстановить файл?\n" + entry.OriginalPath + "\n\n" +
                "Файл может быть опасен. Восстанавливайте только если уверены в его безопасности.",
                "Восстановление", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
            if (answer != DialogResult.Yes) return;

            string path;
            string error;
            if (_quarantine.Restore(entry.Id, out path, out error))
            {
                MessageBox.Show("Файл восстановлен:\n" + path, "Карантин",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                RefreshQuarantine();
                LoadLogs();
            }
            else
            {
                MessageBox.Show("Не удалось восстановить: " + error, "Карантин",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void DeleteSelected()
        {
            QuarantineEntry entry = GetSelectedQuarantine();
            if (entry == null)
            {
                MessageBox.Show("Выберите файл в карантине.", "Карантин",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            DialogResult answer = MessageBox.Show(
                "Удалить файл из карантина навсегда?\n" + entry.FileName,
                "Удаление", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
            if (answer != DialogResult.Yes) return;

            string error;
            if (_quarantine.Delete(entry.Id, out error))
            {
                RefreshQuarantine();
                LoadLogs();
            }
            else
            {
                MessageBox.Show("Не удалось удалить: " + error, "Карантин",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void OpenQuarantineFolder()
        {
            try { Process.Start("explorer.exe", "\"" + _quarantine.QuarantineDir + "\""); }
            catch (Exception ex)
            {
                MessageBox.Show(ex.Message, "Карантин", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        private void LoadLogs()
        {
            if (_logBox == null) return;
            _logBox.SuspendLayout();
            _logBox.Clear();
            List<string> lines = Logger.ReadRecent(2000);
            foreach (string line in lines)
            {
                Color color = Theme.Text;
                if (line.IndexOf("[THREAT]", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    line.IndexOf("[ERROR]", StringComparison.OrdinalIgnoreCase) >= 0)
                    color = Theme.Red;
                else if (line.IndexOf("[WARN]", StringComparison.OrdinalIgnoreCase) >= 0)
                    color = Theme.Orange;
                _logBox.SelectionStart = _logBox.TextLength;
                _logBox.SelectionColor = color;
                _logBox.AppendText(line + Environment.NewLine);
            }
            _logBox.SelectionStart = _logBox.TextLength;
            _logBox.ScrollToCaret();
            _logBox.ResumeLayout();
        }

        private void ClearLogs()
        {
            if (MessageBox.Show("Очистить журнал событий?", "Журнал",
                MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            Logger.Clear();
            LoadLogs();
        }

        private void OpenDataFolder()
        {
            try
            {
                Directory.CreateDirectory(AppPaths.DataDir);
                Process.Start("explorer.exe", "\"" + AppPaths.DataDir + "\"");
            }
            catch (Exception ex)
            {
                MessageBox.Show(ex.Message, "Папка данных", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        private void AddExclusion()
        {
            using (FolderBrowserDialog dialog = new FolderBrowserDialog())
            {
                dialog.Description = "Добавить папку в исключения";
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                string path = dialog.SelectedPath;
                foreach (object item in _lstExclusions.Items)
                {
                    if (String.Equals(Convert.ToString(item), path, StringComparison.OrdinalIgnoreCase))
                        return;
                }
                _lstExclusions.Items.Add(path);
            }
        }

        private void RemoveExclusion()
        {
            if (_lstExclusions.SelectedIndex < 0) return;
            _lstExclusions.Items.RemoveAt(_lstExclusions.SelectedIndex);
        }

        private void SaveSettings()
        {
            _config.RealtimeProtection = _chkRealtime.Checked;
            _config.AutoQuarantineSignatures = _chkAutoSig.Checked;
            _config.AutoQuarantineHeuristics = _chkAutoHeur.Checked;
            _config.EnableHeuristics = _chkHeuristics.Checked;
            _config.MaxFileSizeMb = (int)_numMax.Value;
            _config.LaunchAtStartup = _chkStartup.Checked;

            List<string> exclusions = new List<string>();
            foreach (object item in _lstExclusions.Items)
            {
                string value = Convert.ToString(item);
                if (!String.IsNullOrEmpty(value)) exclusions.Add(value);
            }
            _config.Exclusions = exclusions;
            _config.Normalize();

            bool startupOk = true;
            string startupError = String.Empty;
            try { StartupManager.SetEnabled(_config.LaunchAtStartup); }
            catch (Exception ex)
            {
                startupOk = false;
                startupError = ex.Message;
            }
            _config.LaunchAtStartup = StartupManager.IsEnabled();

            try
            {
                _config.Save();
            }
            catch (Exception ex)
            {
                MessageBox.Show("Не удалось сохранить настройки: " + ex.Message, "Настройки",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            _lstExclusions.Items.Clear();
            foreach (string exclusion in _config.Exclusions) _lstExclusions.Items.Add(exclusion);

            if (_config.RealtimeProtection) StartRealtime();
            else StopRealtime();
            UpdateStatus();
            UpdateAbout();

            string message = "Настройки сохранены.";
            if (!startupOk)
                message += Environment.NewLine + "Автозагрузка не изменена: " + startupError;
            MessageBox.Show(message, "Настройки", MessageBoxButtons.OK,
                startupOk ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        }

        private void ImportSignatures()
        {
            using (OpenFileDialog dialog = new OpenFileDialog())
            {
                dialog.Title = "Импорт базы сигнатур";
                dialog.Filter = "JSON (*.json)|*.json|Все файлы (*.*)|*.*";
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                try
                {
                    string message = _signatures.Import(dialog.FileName);
                    UpdateAbout();
                    LoadLogs();
                    MessageBox.Show(message, "База сигнатур", MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
                catch (Exception ex)
                {
                    MessageBox.Show("Не удалось импортировать базу: " + ex.Message, "База сигнатур",
                        MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
            }
        }

        private void UpdateStatus()
        {
            bool active = _realtime != null && _realtime.IsRunning;
            if (_lblProtection != null)
            {
                _lblProtection.Text = active ? "●  ЗАЩИТА АКТИВНА" : "●  ЗАЩИТА ВЫКЛЮЧЕНА";
                _lblProtection.ForeColor = active ? Color.FromArgb(74, 222, 128) : Color.FromArgb(251, 191, 36);
                _lblProtectionSub.Text = active ? "Мониторинг папок включён" : "Real-time отключён";
            }
            if (_miRealtime != null) _miRealtime.Checked = active;
            if (_lblFooterRight != null)
                _lblFooterRight.Text = String.Format("База: {0} · сигнатур: {1}", _signatures.Version, _signatures.Count);
        }

        private void UpdateAbout()
        {
            if (_lblAboutVersion == null) return;
            Version version = Assembly.GetExecutingAssembly().GetName().Version;
            _lblAboutVersion.Text = "Версия: " + version + " · .NET Framework 4.x · Windows x64";
            _lblAboutDb.Text = String.Format("База сигнатур: {0} · записей: {1} · обновлена: {2}",
                _signatures.Version, _signatures.Count,
                String.IsNullOrEmpty(_signatures.Updated) ? "—" : _signatures.Updated);
            _lblAboutMode.Text = "Источник базы: " + _signatures.LoadedFrom;
            _lblAboutLimits.Text =
                "Ограничения: нет драйвера, нет AMSI/ETW, нет облачной репутации и машинного обучения. " +
                "Архивы не распаковываются. Эвристика может давать ложные срабатывания. " +
                "Это учебно-практический локальный сканер; основную защиту оставьте Microsoft Defender.";
        }

        private void OnRealtimeThreat(ScanResult result)
        {
            if (result == null || IsDisposed) return;
            if (InvokeRequired)
            {
                try { BeginInvoke(new Action<ScanResult>(OnRealtimeThreat), new object[] { result }); }
                catch { }
                return;
            }
            AddDetection(result);
            string action = String.IsNullOrEmpty(result.Action) ? "обнаружен" : result.Action;
            string text = String.Format("{0}\n{1}\n{2}", result.ThreatName,
                Theme.Shorten(result.FileName, 70), action);
            ShowBalloon("Обнаружена угроза", text);
            if (_pageLog.Visible) LoadLogs();
        }

        private void ShowBalloon(string title, string text)
        {
            if (_tray == null) return;
            if ((DateTime.Now - _lastBalloon).TotalSeconds < 4) return;
            _lastBalloon = DateTime.Now;
            try
            {
                _tray.ShowBalloonTip(6000, title, Theme.Shorten(text, 240), ToolTipIcon.Warning);
            }
            catch
            {
            }
        }

        private static Image LoadLogo()
        {
            try
            {
                using (Stream stream = Assembly.GetExecutingAssembly()
                    .GetManifestResourceStream("MouseAntivirus.Logo.png"))
                {
                    if (stream != null) return Image.FromStream(stream);
                }
            }
            catch
            {
            }
            try { return SystemIcons.Shield.ToBitmap(); }
            catch { return SystemIcons.Application.ToBitmap(); }
        }
    }
}

