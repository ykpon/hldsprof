#if defined _dsprof_included
    #endinput
#endif
#define _dsprof_included

#pragma reqlib dsprof

// Returns 0 when there is no active capture or the scope limit was reached.
native ds_prof_enter(const function_name[]);

// Close the scope on every return path, in the same plugin that opened it.
native ds_prof_leave(token);
