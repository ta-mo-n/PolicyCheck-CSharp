using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Data;
using System.Drawing;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace PolicyCheck_CSharp
{
    public partial class MainForm : Form
    {
        public MainForm()
        {
            InitializeComponent();
        }

        private void MainForm_Load(object sender, EventArgs e)
        {
            try
            {
                const string path = @"C:\Windows\System32\GroupPolicy\User\registry.pol";
                var entries = RegistryPolParser.ReadPolFile(path);

                foreach (var entry in entries)
                {
                    Console.WriteLine($"{entry.KeyName}\\{entry.ValueName} ({entry.ValueType}) = {entry.ValueData}");
                    TextBox.Text += $"{entry.KeyName}\\{entry.ValueName} ({entry.ValueType}) = {entry.ValueData}\n";
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Error: {ex.Message}", "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }

            try
            {
                const string path = @"C:\Windows\System32\GroupPolicy\Machine\registry.pol";
                var entries = RegistryPolParser.ReadPolFile(path);

                foreach (var entry in entries)
                {
                    Console.WriteLine($"{entry.KeyName}\\{entry.ValueName} ({entry.ValueType}) = {entry.ValueData}");
                    TextBox.Text += $"{entry.KeyName}\\{entry.ValueName} ({entry.ValueType}) = {entry.ValueData}\n";
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Error: {ex.Message}", "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);

            }

        }
    }
}
