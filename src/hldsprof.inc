#if defined _hldsprof_included
    #endinput
#endif
#define _hldsprof_included

#pragma reqlib hldsprof

// Returns 0 when there is no active capture or the scope limit was reached.
native hlds_prof_enter(const function_name[]);

// Close the scope on every return path, in the same plugin that opened it.
native hlds_prof_leave(token);
