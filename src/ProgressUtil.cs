using System;

namespace MouseAntivirus
{
    internal class ActionProgress<T> : IProgress<T>
    {
        private readonly Action<T> _action;

        public ActionProgress(Action<T> action)
        {
            _action = action;
        }

        public void Report(T value)
        {
            if (_action != null) _action(value);
        }
    }
}
