using System;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;

namespace ClaudeGuardNative
{
    internal sealed partial class GuardMainWindow
    {
        private bool savingBridgeSettings;

        private static TextBox BridgeField(StackPanel host,string id,string caption,string text,bool folder,bool multiline)
        {
            var label=OrbitText(caption,15,OrbitInk,true);
            label.Margin=new Thickness(0,12,0,6);
            host.Children.Add(label);
            var row=OrbitColumns(0,-1);
            var input=new TextBox {Text=text??"",FontSize=15,Foreground=BrushFrom(OrbitInk),
                Background=BrushFrom("#F5F9FF"),BorderBrush=BrushFrom(OrbitLine),Padding=new Thickness(9,7,9,7),
                VerticalContentAlignment=VerticalAlignment.Center,VerticalAlignment=VerticalAlignment.Center,
                AcceptsReturn=multiline,TextWrapping=TextWrapping.Wrap,MinLines=multiline?2:1,MaxLines=multiline?5:3,
                VerticalScrollBarVisibility=ScrollBarVisibility.Auto,MaxLength=8192};
            AutomationProperties.SetLabeledBy(input,label); OrbitIdentify(input,id);
            OrbitColumn(row,input,1);
            var browse=OrbitLink(id+"Browse",OrbitT("Browse","\u9009\u62e9"),"Folder",delegate{
                if(folder){
                    using(var choice=new System.Windows.Forms.FolderBrowserDialog()){
                        choice.ShowNewFolderButton=false;choice.Description=caption;
                        if(choice.ShowDialog()!=System.Windows.Forms.DialogResult.OK)return;
                        input.Text=multiline&&input.Text.Trim().Length>0?input.Text.TrimEnd()+Environment.NewLine+choice.SelectedPath:choice.SelectedPath;
                    }
                } else {
                    var choice=new Microsoft.Win32.OpenFileDialog{CheckFileExists=true,Multiselect=false,
                        Filter="Windows programs (*.exe)|*.exe",Title=caption};
                    if(choice.ShowDialog()==true)input.Text=choice.FileName;
                }
            });
            browse.Margin=new Thickness(12,0,0,0);
            OrbitColumn(row,browse,2);host.Children.Add(row);
            return input;
        }

        private Action AddBridgeSettings(StackPanel body)
        {
            BridgeOptions initial;
            try { initial=BridgeInstall.Load(); } catch { initial=BridgeOptions.Defaults(); }
            bool configured=BridgeInstall.Configured;
            var details=new StackPanel {Margin=new Thickness(23,7,23,21)};
            details.Visibility=configured?Visibility.Collapsed:Visibility.Visible;
            var link=OrbitLink("BridgeConfigure",OrbitT("Configure","\u8bbe\u7f6e"),"Settings",delegate{
                details.Visibility=details.Visibility==Visibility.Visible?Visibility.Collapsed:Visibility.Visible;
            });
            OrbitHeading(body,OrbitT("Local setup","\u672c\u673a\u8bbe\u7f6e"),link);
            var group=OrbitGroup(body);
            var summary=OrbitText("",16,OrbitSlate,false);
            summary.Margin=new Thickness(23,18,23,18); group.Children.Add(summary);
            group.Children.Add(details);
            var fields=new StackPanel();details.Children.Add(fields);
            var node=BridgeField(fields,"BridgeNode","Node.js 22.13+   \u00b7   node.exe",initial.Node,false,false);
            var py=BridgeField(fields,"BridgePython","Python 3.11+   \u00b7   python.exe",initial.Python,false,false);
            var home=BridgeField(fields,"BridgeCodexHome",OrbitT("Codex data folder","Codex \u8d44\u6599\u6587\u4ef6\u5939"),initial.CodexHome,true,false);
            var cli=BridgeField(fields,"BridgeCli",OrbitT("Optional Claude Code CLI   \u00b7   claude.exe","Claude Code \u547d\u4ee4\u884c\u7248\uff08\u53ef\u7559\u7a7a\uff09   \u00b7   claude.exe"),initial.Cli,false,false);
            var denied=BridgeField(fields,"BridgeBlocked",OrbitT("Folders excluded for Claude, one per line","\u7981\u6b62 Claude \u8fde\u63a5\u7684\u6587\u4ef6\u5939\uff0c\u6bcf\u884c\u4e00\u4e2a"),
                String.Join(Environment.NewLine,initial.Blocked??new string[0]),true,true);
            var note=OrbitText(OrbitT("Choose trusted x64 programs on a local drive. Save again after a runtime update.",
                "\u8bf7\u9009\u62e9\u672c\u673a\u4e0a\u53ef\u4fe1\u7684 64 \u4f4d\u7a0b\u5e8f\u3002\u66f4\u65b0\u8fd0\u884c\u73af\u5883\u540e\uff0c\u8bf7\u518d\u4fdd\u5b58\u4e00\u6b21\u3002"),15,OrbitSlate,false);
            note.Margin=new Thickness(0,12,0,15);details.Children.Add(note);
            var profileRow=new WrapPanel{Margin=new Thickness(0,6,0,8)};
            string[] clients={"Codex","Claude","Antigravity",OrbitT("Sidecar","\u63a5\u6536\u7aef")};
            int selected=0;
            var header=OrbitText("",15,OrbitSlate,false);
            header.Margin=new Thickness(2,0,3,8);
            var config=new TextBox {IsReadOnly=true,FontFamily=new FontFamily("Consolas"),FontSize=14,
                TextWrapping=TextWrapping.Wrap,VerticalScrollBarVisibility=ScrollBarVisibility.Auto,
                Foreground=BrushFrom(OrbitInk),Background=BrushFrom("#F5F9FF"),BorderBrush=BrushFrom(OrbitLine),
                Padding=new Thickness(12),MinHeight=86,MaxHeight=190};
            OrbitIdentify(config,"BridgeRegistration");
            string[] tips={OrbitT("In config.toml, use this one entry in place of the previous Claude Guard Bridge sections. Keep unrelated servers.","\u8bf7\u5728 config.toml \u91cc\u7528\u8fd9\u9879\u8bbe\u7f6e\u53d6\u4ee3\u539f\u6709\u7684 Claude Guard Bridge \u8bbe\u7f6e\uff0c\u5e76\u4fdd\u7559\u5176\u4ed6\u670d\u52a1\u3002"),
                OrbitT("Merge these entries into the Claude MCP servers you use.","\u5c06\u8fd9\u4e9b\u6761\u76ee\u5408\u5e76\u5230\u4f60\u4f7f\u7528\u7684 Claude MCP \u914d\u7f6e\u3002"),
                OrbitT("Merge this server into Antigravity mcp_config.json.","\u5c06\u8fd9\u4e2a\u670d\u52a1\u5408\u5e76\u5230 Antigravity \u7684 mcp_config.json\u3002"),
                OrbitT("Use this sidecar.json for the codex-bridge receiver in Antigravity.","\u5728 Antigravity \u7684 codex-bridge \u63a5\u6536\u7aef\u4f7f\u7528\u8fd9\u4efd sidecar.json\u3002")};
            var switches=new Button[clients.Length];
            Action render=delegate{
                for(int i=0;i<switches.Length;i++)switches[i].IsEnabled=(i!=selected);
                header.Text=tips[selected];AutomationProperties.SetName(config,clients[selected]);
                try{config.Text=BridgeRegistration.Get(selected);}
                catch{config.Text="";}
            };
            for(int i=0;i<clients.Length;i++){
                int slot=i;
                switches[i]=OrbitLink("BridgeClient"+i,clients[i],i==1?"Desktop":i==0?"Code":"Connection",delegate{selected=slot;render();});
                switches[i].Margin=new Thickness(0,0,15,5);profileRow.Children.Add(switches[i]);
            }
            var registration=new StackPanel();
            var copy=OrbitLink("BridgeCopy",OrbitT("Copy","\u590d\u5236"),"Code",delegate{
                if(String.IsNullOrEmpty(config.Text))return;
                try { Clipboard.SetText(config.Text);header.Text=OrbitT("Copied. Keep your other entries.","\u5df2\u590d\u5236\u3002\u8bf7\u4fdd\u7559\u5176\u4ed6\u539f\u6709\u6761\u76ee\u3002"); }
                catch {config.SelectAll();config.Focus();header.Text=OrbitT("Press Ctrl+C to copy.","\u6309 Ctrl+C \u590d\u5236\u3002");}
            });
            OrbitHeading(registration,OrbitT("Connect your apps","\u8fde\u63a5\u5e94\u7528"),copy);
            var entries=OrbitGroup(registration);
            var content=new StackPanel{Margin=new Thickness(22,14,22,19)};
            entries.Children.Add(content);content.Children.Add(profileRow);content.Children.Add(header);content.Children.Add(config);
            var caution=OrbitText(OrbitT("Keep other servers. Enable Bridge before reconnecting. Saving paths regenerates these entries.",
                "\u4fdd\u7559\u5176\u4ed6\u670d\u52a1\u3002\u8bf7\u5148\u5f00\u542f Bridge\uff0c\u518d\u91cd\u65b0\u8fde\u63a5\u3002\u4fdd\u5b58\u8def\u5f84\u540e\u987b\u66f4\u65b0\u8fd9\u4e9b\u6761\u76ee\u3002"),14,OrbitSlate,false);
            caution.Margin=new Thickness(0,12,0,0);content.Children.Add(caution);
            var save=OrbitPill("BridgeSave",OrbitT("Verify and save","\u6838\u5bf9\u5e76\u4fdd\u5b58"),"Check",true,delegate{});
            save.HorizontalAlignment=HorizontalAlignment.Left;
            var saveRow=new StackPanel(); saveRow.Children.Add(save); details.Children.Add(saveRow);
            body.Children.Add(registration);
            Action refresh=delegate{
                bool editable=!savingBridgeSettings && (bridgeSnapshot.State=="off"||
                    (bridgeSnapshot.State=="attention"&&!bridgeSnapshot.Enabled));
                fields.IsEnabled=save.IsEnabled=editable;
                registration.Visibility=configured?Visibility.Visible:Visibility.Collapsed;
                summary.Text=savingBridgeSettings?OrbitT("Checking local files\u2026","\u6b63\u5728\u6838\u5bf9\u672c\u673a\u6587\u4ef6\u2026"):
                    configured ? (editable ? OrbitT("Files saved. Use the switch above to connect.","\u8bbe\u7f6e\u5df2\u4fdd\u5b58\u3002\u53ef\u7528\u4e0a\u65b9\u5f00\u5173\u8fde\u63a5\u3002"):
                        OrbitT("Turn Bridge off before changing paths.","\u8bf7\u5148\u5173\u95ed Bridge\uff0c\u624d\u66f4\u6539\u8def\u5f84\u3002")) :
                    OrbitT("Choose your x64 programs and Codex folder to get started.","\u8bf7\u9009\u62e9 64 \u4f4d\u7a0b\u5e8f\u548c Codex \u6587\u4ef6\u5939\u3002");
            };
            save.Click+=async delegate{
                if(savingBridgeSettings||!save.IsEnabled)return;
                var choices=new BridgeOptions{Node=node.Text.Trim(),Python=py.Text.Trim(),Cli=cli.Text.Trim(),CodexHome=home.Text.Trim(),
                    Blocked=denied.Text.Split(new[]{'\n','\r'},StringSplitOptions.RemoveEmptyEntries)
                        .Select(x=>x.Trim()).Where(x=>x.Length>0).Distinct(StringComparer.OrdinalIgnoreCase).ToArray()};
                savingBridgeSettings=true;refresh();PaintBridge();PaintBridgeTray();
                bool saved=false;
                try{
                    await Task.Run(delegate{BridgeInstall.Configure(choices);});
                    configured=true;render();details.Visibility=Visibility.Collapsed;
                    saved=true;
                }catch(Exception){
                    note.Foreground=BrushFrom(OrbitAmber);
                    note.Text=OrbitT("Check the paths, x64 versions, folder access and matching Guard files. Close Bridge before saving.",
                        "\u8bf7\u68c0\u67e5\u8def\u5f84\u300164 \u4f4d\u7248\u672c\u3001\u6587\u4ef6\u5939\u6743\u9650\u548c\u914d\u5957\u7684 Guard \u6587\u4ef6\u3002\u4fdd\u5b58\u524d\u8bf7\u5173\u95ed Bridge\u3002");
                }finally{savingBridgeSettings=false;refresh();PaintBridge();PaintBridgeTray();}
                if(saved)RefreshBridgeStatus();
            };
            if(configured)render();refresh();return refresh;
        }
    }
}
