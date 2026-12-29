using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Management.Automation;

namespace ClaudeGuardNative
{
    // The map contains only expected fields from the authenticated full read.
    // The live rules and associations are checked afresh on every turn.
    public sealed class EffectiveRuleValidator
    {
        private sealed class Scope
        {
            public readonly string Alias, Program, Package, Address;
            public readonly bool MayBeDisconnected;

            public Scope(string key, Hashtable required)
            {
                if (key == null) throw new InvalidDataException("Invalid firewall proof mapping.");
                string[] fields = key.Split('\u001f');
                if (fields.Length != 4) throw new InvalidDataException("Invalid firewall proof mapping.");
                Alias = fields[0];
                Program = fields[1];
                Package = fields[2];
                Address = fields[3];
                object enforcement = Unwrap(required[key]);
                MayBeDisconnected = enforcement is bool && !(bool)enforcement;
            }
        }

        private readonly Hashtable scopes;

        public EffectiveRuleValidator(Hashtable keys, Hashtable required)
        {
            if (keys == null || required == null || keys.Count == 0)
                throw new InvalidDataException("Incomplete rule map.");
            scopes = (Hashtable)keys.Clone();
            foreach (DictionaryEntry entry in keys)
                scopes[entry.Key] = new Scope(Unwrap(entry.Value) as string, required);
        }

        public Turn Bind(PSObject[] rules, int segment)
        {
            return new Turn(this, rules, segment);
        }

        public sealed class Turn
        {
            private readonly PSObject[] rules;
            private readonly int segment;
            private readonly string[] names;
            private readonly Scope[] expected;
            private bool metadataChecked;

            internal Turn(EffectiveRuleValidator validator, PSObject[] rules, int segment)
            {
                if (segment != 1 && segment != 2) throw new InvalidDataException("Unknown verification stage.");
                if (rules == null || rules.Length != validator.scopes.Count)
                    throw new InvalidDataException("Unexpected active rule set.");
                this.rules = rules;
                this.segment = segment;
                names = new string[rules.Length];
                expected = new Scope[rules.Length];
                var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                for (int index = 0; index < rules.Length; ++index)
                {
                    string name = Text(Property(Properties(rules[index]), "Name"));
                    var scope = validator.scopes[name] as Scope;
                    if (scope == null || !seen.Add(name)) throw new InvalidDataException("Unexpected active rule set.");
                    names[index] = name;
                    expected[index] = scope;
                }
            }

            public void ValidateMetadata()
            {
                if (segment == 1)
                    for (int index = 0; index < rules.Length; ++index)
                        CheckMetadata(rules[index], names[index], expected[index]);
                metadataChecked = true;
            }

            public void ValidateFilters(Hashtable filters, string ipv6Range)
            {
                if (!metadataChecked) throw new InvalidDataException("Effective rule metadata was not checked.");
                if (segment == 1)
                {
                    if (filters == null || filters.Count != 4) throw new InvalidDataException("Missing primary filter class.");
                    Hashtable interfaces = Column(filters, "InterfaceType"), applications = Column(filters, "Application"),
                        ports = Column(filters, "Port"), security = Column(filters, "Security");
                    for (int index = 0; index < names.Length; ++index)
                    {
                        string name = names[index];
                        CheckIdentity(index);
                        CheckPrimary(name, expected[index], Properties(interfaces[name]), Properties(applications[name]),
                            Properties(ports[name]), Properties(security[name]));
                    }
                }
                else
                {
                    if (filters == null || filters.Count != 3) throw new InvalidDataException("Missing network or service filter class.");
                    Hashtable services = Column(filters, "Service"), addresses = Column(filters, "Address"),
                        interfaces = Column(filters, "Interface");
                    for (int index = 0; index < names.Length; ++index)
                    {
                        string name = names[index];
                        CheckIdentity(index);
                        CheckNetwork(name, expected[index], Properties(services[name]), Properties(addresses[name]),
                            Properties(interfaces[name]), ipv6Range);
                    }
                }
            }

            private void CheckIdentity(int index)
            {
                if (!StringComparer.OrdinalIgnoreCase.Equals(names[index], Text(Property(Properties(rules[index]), "Name"))))
                    throw new InvalidDataException("Unexpected active rule set.");
            }
        }

        private static object Unwrap(object value)
        {
            var wrapped = value as PSObject;
            return wrapped == null ? value : wrapped.BaseObject;
        }

        private static Hashtable Column(Hashtable filters, string name)
        {
            var column = Unwrap(filters[name]) as Hashtable;
            if (column == null) throw new InvalidDataException("Missing effective firewall filter class.");
            return column;
        }

        private static PSMemberInfoCollection<PSPropertyInfo> Properties(object row)
        {
            // Keep the NetSecurity type adapters. They supply Name and convert
            // the provider's raw numeric enums and enforcement bitmask.
            return row == null ? null : PSObject.AsPSObject(row).Properties;
        }

        private static object Property(PSMemberInfoCollection<PSPropertyInfo> properties, string name)
        {
            PSPropertyInfo property = properties == null ? null : properties[name];
            return property == null ? null : property.Value;
        }

        private static string Text(object value)
        {
            return value == null ? "" : LanguagePrimitives.ConvertTo<string>(value);
        }

        private static bool Same(object value, object expected, bool ignoreCase = true)
        {
            return LanguagePrimitives.Equals(value, expected, ignoreCase, CultureInfo.InvariantCulture);
        }

        private static bool TextIs(PSMemberInfoCollection<PSPropertyInfo> row, string field, string expected)
        {
            return Same(Text(Property(row, field)), expected);
        }

        private static IEnumerable Values(object value)
        {
            return LanguagePrimitives.GetEnumerable(value) ?? new[] { value };
        }

        private static bool HasValue(object value)
        {
            foreach (object item in Values(value))
                if (LanguagePrimitives.IsTrue(item)) return true;
            return false;
        }

        private static bool TryOne(object value, out object single)
        {
            IEnumerable items = LanguagePrimitives.GetEnumerable(value);
            if (items == null)
            {
                single = value;
                return true;
            }
            IEnumerator iterator = items.GetEnumerator();
            try
            {
                bool found = iterator.MoveNext();
                single = found ? iterator.Current : null;
                return found && !iterator.MoveNext();
            }
            finally
            {
                var disposable = iterator as IDisposable;
                if (disposable != null) disposable.Dispose();
            }
        }

        private static bool IsAny(PSMemberInfoCollection<PSPropertyInfo> filter, string field)
        {
            object value;
            return TryOne(Property(filter, field), out value) && Same(Text(value), "Any");
        }

        private static void CheckMetadata(PSObject row, string name, Scope expected)
        {
            PSMemberInfoCollection<PSPropertyInfo> rule = Properties(row);
            if (!TextIs(rule, "Enabled", "True") || !TextIs(rule, "Action", "Block") ||
                !TextIs(rule, "Direction", "Outbound") || !TextIs(rule, "Profile", "Any") ||
                !TextIs(rule, "PolicyStoreSourceType", "Local") || !TextIs(rule, "PolicyStoreSource", "PersistentStore") ||
                !TextIs(rule, "EdgeTraversalPolicy", "Block") || LanguagePrimitives.IsTrue(Property(rule, "LooseSourceMapping")) ||
                LanguagePrimitives.IsTrue(Property(rule, "LocalOnlyMapping")) || LanguagePrimitives.IsTrue(Property(rule, "Owner")) ||
                LanguagePrimitives.IsTrue(Property(rule, "PolicyAppId")) || LanguagePrimitives.IsTrue(Property(rule, "PackageFamilyName")) ||
                HasValue(Property(rule, "Platforms")) || HasValue(Property(rule, "RemoteDynamicKeywordAddresses")))
                throw new InvalidDataException("A recorded firewall rule has been changed: " + name);

            bool enforced = false, disconnected = false;
            foreach (object status in Values(Property(rule, "EnforcementStatus")))
            {
                // PowerShell -notin compares each permitted string on the left.
                if (!Same("Enforced", status) && !Same("ProfileInactive", status) && !Same("NoInterface", status))
                    throw new InvalidDataException("Windows is not enforcing a recorded firewall rule: " + name);
                if (!enforced) enforced = Same(status, "Enforced");
                if (!disconnected) disconnected = Same(status, "NoInterface");
            }
            string primary = Text(Property(rule, "PrimaryStatus"));
            if (!(enforced && Same(primary, "OK")) &&
                !(expected.MayBeDisconnected && disconnected && Same(primary, "Inactive")))
                throw new InvalidDataException("Windows is not enforcing a recorded firewall rule: " + name);
        }

        private static void CheckPrimary(string name, Scope expected,
            PSMemberInfoCollection<PSPropertyInfo> interfaceType, PSMemberInfoCollection<PSPropertyInfo> application,
            PSMemberInfoCollection<PSPropertyInfo> port, PSMemberInfoCollection<PSPropertyInfo> security)
        {
            if (!IsAny(interfaceType, "InterfaceType")) throw new InvalidDataException("A local network scope changed.");
            if (!IsAny(port, "Protocol") || !IsAny(port, "LocalPort") || !IsAny(port, "RemotePort") ||
                !IsAny(port, "IcmpType") || !IsAny(port, "DynamicTarget") ||
                !Same(Text(Property(security, "Authentication")), "NotRequired") ||
                !Same(Text(Property(security, "Encryption")), "NotRequired") ||
                !Same(Text(Property(security, "OverrideBlockRules")), "False") ||
                !IsAny(security, "LocalUser") || !IsAny(security, "RemoteUser") || !IsAny(security, "RemoteMachine"))
                throw new InvalidDataException("A recorded firewall rule now has a narrower match: " + name);

            string program = Text(Property(application, "Program"));
            string package = Text(Property(application, "Package"));
            if (Same(program, "Any")) program = "";
            if (Same(package, "Any")) package = "";
            if (String.IsNullOrEmpty(program) == String.IsNullOrEmpty(package))
                throw new InvalidDataException("A recorded firewall rule no longer identifies one application: " + name);
            if (!Same(expected.Program, program, false) || !Same(expected.Package, package, false))
                throw new InvalidDataException("The verified application scope changed.");
        }

        private static void CheckNetwork(string name, Scope expected, PSMemberInfoCollection<PSPropertyInfo> service,
            PSMemberInfoCollection<PSPropertyInfo> address, PSMemberInfoCollection<PSPropertyInfo> network, string ipv6Range)
        {
            if (!IsAny(service, "Service")) throw new InvalidDataException("A recorded firewall rule has a narrower service match.");
            if (!IsAny(address, "LocalAddress")) throw new InvalidDataException("A local network scope changed.");
            object alias, remoteAddress;
            if (!TryOne(Property(network, "InterfaceAlias"), out alias) || !LanguagePrimitives.IsTrue(alias) ||
                !TryOne(Property(address, "RemoteAddress"), out remoteAddress))
                throw new InvalidDataException("A recorded firewall rule has an unexpected interface or address scope: " + name);
            string remote = Text(remoteAddress);
            if (Same(remote, "::/0")) remote = ipv6Range;
            if (!Same(remote, "Any") && !Same(remote, ipv6Range))
                throw new InvalidDataException("A recorded firewall rule has an unexpected remote address scope: " + name);
            if (!Same(expected.Alias, Text(alias), false) || !Same(expected.Address, remote, false))
                throw new InvalidDataException("The verified interface or address scope changed.");
        }
    }
}
