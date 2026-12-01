"""Shared terminal progress bar for ASE Python tools."""

import sys

BAR_WIDTH = 30


def show_progress(now, total, msg, log_fn=None, non_tty_interval=1):
    """Render an in-place progress bar with percentage and [now/total] count."""
    if total <= 0:
        return
    p = min((now * 100) // total, 100)
    filled = (p * BAR_WIDTH) // 100
    if filled == 0:
        bar = '>' + ' ' * (BAR_WIDTH - 1)
    elif filled >= BAR_WIDTH:
        bar = '=' * BAR_WIDTH
    else:
        bar = '=' * (filled - 1) + '>' + ' ' * (BAR_WIDTH - filled)

    line = '[%s] %3d%% [%d/%d] %s' % (bar, p, now, total, msg)
    if sys.stderr.isatty():
        sys.stderr.write('\r\033[K' + line)
        sys.stderr.flush()
        if now >= total:
            sys.stderr.write('\n')
    elif non_tty_interval <= 1 or now == 1 or now >= total or now % non_tty_interval == 0:
        if log_fn is not None:
            log_fn('%s', line)
        else:
            sys.stderr.write(line + '\n')
            sys.stderr.flush()
