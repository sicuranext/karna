import React from "react";

/* What every part of the console may read: the edition's capabilities, the
 * caller (me) and can(action), the data mode, the session from the edition's
 * auth adapter, and the registered navigation and Settings sections. */
export const ConsoleContext = React.createContext(null);
export const useConsole = () => React.useContext(ConsoleContext);
