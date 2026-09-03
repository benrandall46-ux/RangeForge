using System.Windows;
using System.Windows.Controls;
using RangeForge.App.Services;

namespace RangeForge.App;

public partial class HelpWindow : Window
{
    public HelpWindow(string? initialTopic = null)
    {
        InitializeComponent();
        RefreshList(null);
        // pre-select the topic for the current tab, else the overview
        var target = HelpContent.ForTab(initialTopic) ?? HelpContent.Topics.FirstOrDefault();
        if (target is not null) HelpList.SelectedItem = HelpList.Items.Cast<HelpTopic>().FirstOrDefault(t => t.Title == target.Title);
        if (HelpList.SelectedItem is null && HelpList.Items.Count > 0) HelpList.SelectedIndex = 0;
    }

    private void RefreshList(string? filter)
    {
        var q = filter?.Trim().ToLowerInvariant();
        var items = string.IsNullOrEmpty(q)
            ? HelpContent.Topics
            : HelpContent.Topics.Where(t => (t.Title + " " + t.Body).ToLowerInvariant().Contains(q)).ToList();
        HelpList.ItemsSource = items;
    }

    private void HelpSearch_TextChanged(object sender, TextChangedEventArgs e)
    {
        RefreshList(HelpSearch.Text);
        if (HelpList.SelectedItem is null && HelpList.Items.Count > 0) HelpList.SelectedIndex = 0;
    }

    private void HelpList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (HelpList.SelectedItem is not HelpTopic t) return;
        HelpTitle.Text = t.Title;
        HelpBody.Text = t.Body;
    }
}
