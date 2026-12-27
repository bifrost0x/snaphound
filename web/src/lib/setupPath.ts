import { createContext, use } from 'react';

/** Where choosing a backup happens and where it leads: in the settings, or as a part of the first setup. */
export const SetupPath = createContext({ base: '/sources/new', done: '/' });
export const useSetupPath = () => use(SetupPath);
