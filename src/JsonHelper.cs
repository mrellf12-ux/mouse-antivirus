using System;
using System.Web.Script.Serialization;

namespace MouseAntivirus
{
    internal static class JsonHelper
    {
        public static string Serialize(object value)
        {
            JavaScriptSerializer js = new JavaScriptSerializer();
            js.MaxJsonLength = Int32.MaxValue;
            js.RecursionLimit = 100;
            return js.Serialize(value);
        }

        public static T Deserialize<T>(string json)
        {
            JavaScriptSerializer js = new JavaScriptSerializer();
            js.MaxJsonLength = Int32.MaxValue;
            js.RecursionLimit = 100;
            return js.Deserialize<T>(json);
        }
    }
}
