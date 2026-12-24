using ConsoleMonster;
using ConsoleMonster.Layout;
using ConsoleMonster.Text;
using ConsoleMonster.Widgets;
using System;
using System.Collections;
using System.Linq;

namespace DomainDetective.Example {
    internal class Helpers {
        public static void ShowProperties(string analysisOf, object obj) {
            Console.WriteLine("----");
            Console.WriteLine($"Analysis of {analysisOf}:");
            var properties = obj.GetType().GetProperties();
            foreach (var property in properties) {
                var value = property.GetValue(obj);
                if (value is IList listValue) {
                    Console.WriteLine($"- {property.Name}:");
                    foreach (var item in listValue) {
                        Console.WriteLine($"  * {item}");
                    }
                } else {
                    Console.WriteLine($"- {property.Name}: {value}");
                }
            }
        }

        /// <summary>
        ///     Adds the properties of <paramref name="obj"/> to <paramref name="table"/>.
        /// </summary>
        /// <param name="table">Table instance to add rows to.</param>
        /// <param name="obj">Object whose properties will be read.</param>
        /// <param name="listAsString">When true, list values are rendered as comma separated strings.</param>
        private static void AddPropertiesTable(Table table, object obj, bool listAsString = false, bool unicode = false) {
            if (obj == null) {
                return;
            }
            var properties = obj.GetType().GetProperties();
            foreach (var property in properties) {
                var value = property.GetValue(obj);
                if (value is IList listValue) {
                    if (listAsString || value is byte[]) {
                        var listString = string.Join(", ", listValue.Cast<object>());
                        table.PlainRow(property.Name, listString);
                    } else {
                        var nestedTable = CreateTable("Index", "Value");

                        for (int i = 0; i < listValue.Count; i++) {
                            nestedTable.PlainRow(i.ToString(), listValue[i]?.ToString() ?? "null");
                        }

                        table.Row(property.Name, TableCell.FromValue(nestedTable));
                    }
                } else {
                    if (value is IDictionary dictionaryValue) {
                        var nestedTable = CreateTable("Key", "Value");

                        foreach (DictionaryEntry entry in dictionaryValue) {
                            nestedTable.PlainRow(entry.Key.ToString(), entry.Value?.ToString() ?? "null");
                        }
                        table.Row(property.Name, TableCell.FromValue(nestedTable));
                    } else {
                        table.PlainRow(property.Name, value?.ToString() ?? "null");
                    }
                }
            }
        }

        /// <summary>
        ///     Displays a table of property names and values for the supplied object or list.
        /// </summary>
        /// <param name="analysisOf">Title shown in the output panel.</param>
        /// <param name="objs">Object, dictionary or list to inspect.</param>
        /// <param name="perProperty">Currently unused.</param>
        public static void ShowPropertiesTable(string analysisOf, object objs, bool perProperty = false, bool unicode = false) {
            var table = CreateTable("Property", "Value");

            if (objs is IDictionary dictionary) {
                foreach (DictionaryEntry entry in dictionary) {
                    var obj = entry.Value;
                    var properties = obj.GetType().GetProperties();
                    foreach (var property in properties) {
                        var value = property.GetValue(obj);
                        if (value is IList listValue) {
                            var listString = string.Join(", ", listValue.Cast<object>());
                            table.PlainRow($"{entry.Key}.{property.Name}", listString);
                        } else {
                            table.PlainRow($"{entry.Key}.{property.Name}", value?.ToString() ?? "null");
                        }
                    }
                }
            } else if (objs is IList list) {
                foreach (var obj in list) {
                    AddPropertiesTable(table, obj, unicode: unicode);
                }
            } else {
                AddPropertiesTable(table, objs, unicode: unicode);
            }

            Terminal.Write(new Panel(table, Markup.Escape($"Analysis of {analysisOf}")));
        }

        /// <summary>
        ///     Creates a two-column table that keeps its grid for a single row and shows long values in full.
        /// </summary>
        private static Table CreateTable(string keyHeader, string valueHeader) {
            return new Table { RecordViewRows = 0, WrapLines = 0 }
                .Column(keyHeader)
                .Column(valueHeader);
        }
    }
}