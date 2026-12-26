import {createClient} from '@supabase/supabase-js';
const url=import.meta.env.VITE_SUPABASE_URL,key=import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY;
export const supabase=url&&key?createClient(url,key):null;
export async function savePreferences(p,user){if(!supabase||!user)throw Error('Sign in to a configured dedicated project first.');const {error}=await supabase.from('ps06_preferences').upsert({owner_id:user.id,preferences:p});if(error)throw error;}
export async function loadPreferences(user){if(!supabase||!user)throw Error('Sign in first.');const {data,error}=await supabase.from('ps06_preferences').select('preferences').eq('owner_id',user.id).maybeSingle();if(error)throw error;return data?.preferences}
export async function saveReport(report,user){if(!supabase||!user)throw Error('Sign in first.');const {error}=await supabase.from('ps06_reports').insert({owner_id:user.id,sample_id:report.sample_id,data_type:report.data_type,report});if(error)throw error}
export async function listReports(user){if(!supabase||!user)throw Error('Sign in first.');const {data,error}=await supabase.from('ps06_reports').select('id,sample_id,data_type,created_at').eq('owner_id',user.id).order('created_at',{ascending:false}).limit(30);if(error)throw error;return data}
