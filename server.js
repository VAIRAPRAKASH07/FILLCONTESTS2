// ============================================================================
// STUDENT CODING & HACKATHON PORTAL - SUPABASE BACKEND
// ============================================================================
// Complete rewrite using Supabase client instead of Google Sheets
// No changes needed to Vercel config - add SUPABASE_URL and SUPABASE_KEY

import { createClient } from '@supabase/supabase-js';
import crypto from 'crypto';

// ============================================================================
// CONFIGURATION & INITIALIZATION
// ============================================================================

const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_KEY = process.env.SUPABASE_KEY;

if (!SUPABASE_URL || !SUPABASE_KEY) {
  throw new Error('SUPABASE_URL and SUPABASE_KEY environment variables are required');
}

const supabase = createClient(SUPABASE_URL, SUPABASE_KEY);

const CONFIG = {
  SESSION_EXPIRY_MINUTES: 480,
  RESPONSE_TYPES: { YES: 'YES', NO: 'NO', NO_RESPONSE: 'NO_RESPONSE' },
  REQUEST_STATUS: { PENDING: 'PENDING', APPROVED: 'APPROVED', REJECTED: 'REJECTED' },
  AUTHORITY_ROLES: ['STAFF', 'HOD', 'MENTOR', 'DEAN'],
  USER_TYPES: { STUDENT: 'STUDENT', AUTHORITY: 'AUTHORITY' }
};

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

function hashPassword(password) {
  return crypto.createHash('sha256').update(String(password)).digest('hex');
}

function verifyPassword(password, hash) {
  return hashPassword(password) === String(hash || '').trim();
}

function generateId(prefix) {
  return prefix + '_' + crypto.randomBytes(8).toString('hex').substring(0, 12);
}

function norm(v) {
  return String(v == null ? '' : v).trim();
}

function upper(v) {
  return norm(v).toUpperCase();
}

function errorResponse(message) {
  return { success: false, data: null, message: String(message || 'Unknown error') };
}

function successResponse(data) {
  return { success: true, data: data == null ? null : data, message: null };
}

// ============================================================================
// SESSION MANAGEMENT
// ============================================================================

async function createSession(userId, userType, role = '', userName = '') {
  const token = generateId('SESSION');
  const expiresAt = new Date(Date.now() + CONFIG.SESSION_EXPIRY_MINUTES * 60000);

  const { data, error } = await supabase
    .from('sessions')
    .insert({
      session_token: token,
      user_id: userId,
      user_type: userType,
      user_name: norm(userName),
      role: role || null,
      expires_at: expiresAt.toISOString(),
      active: true
    })
    .select()
    .single();

  if (error) throw new Error(`Session creation failed: ${error.message}`);

  return {
    sessionToken: token,
    expiresAt: expiresAt.toISOString()
  };
}

async function validateSession(token) {
  token = norm(token);
  if (!token) return null;

  const { data, error } = await supabase
    .from('sessions')
    .select('*')
    .eq('session_token', token)
    .eq('active', true)
    .single();

  if (error || !data) return null;

  const expires = new Date(data.expires_at);
  if (expires.getTime() <= Date.now()) {
    // Session expired, mark as inactive
    await supabase
      .from('sessions')
      .update({ active: false })
      .eq('session_token', token);
    return null;
  }

  return {
    sessionToken: token,
    userId: norm(data.user_id),
    userType: upper(data.user_type),
    role: norm(data.role || ''),
    createdAt: data.created_at,
    expiresAt: data.expires_at
  };
}

async function verifyAuthentication(token) {
  const session = await validateSession(token);
  return session
    ? { valid: true, session: session }
    : { valid: false, error: errorResponse('Session expired or invalid. Please login again.') };
}

async function verifyStudent(token) {
  const a = await verifyAuthentication(token);
  if (!a.valid) return a;
  return a.session.userType === CONFIG.USER_TYPES.STUDENT
    ? a
    : { valid: false, error: errorResponse('Student access required.') };
}

async function verifyAuthority(token) {
  const a = await verifyAuthentication(token);
  if (!a.valid) return a;
  return a.session.userType === CONFIG.USER_TYPES.AUTHORITY
    ? a
    : { valid: false, error: errorResponse('Authority access required.') };
}

async function logout(sessionToken) {
  const token = norm(sessionToken);
  if (!token) return errorResponse('No session token provided.');

  const { error } = await supabase
    .from('sessions')
    .update({ active: false })
    .eq('session_token', token);

  if (error) return errorResponse(`Logout failed: ${error.message}`);

  return successResponse({ message: 'Logged out successfully.' });
}

// ============================================================================
// STUDENT MANAGEMENT
// ============================================================================

async function findStudentByRegNo(regNo) {
  const { data, error } = await supabase
    .from('students')
    .select('*')
    .eq('reg_no', norm(regNo))
    .eq('active', true)
    .single();

  return error ? null : data;
}

async function loginStudent(registerNumber, password) {
  try {
    const student = await findStudentByRegNo(registerNumber);
    if (!student) return errorResponse('Register number not found.');

    if (!verifyPassword(password, student.password_hash))
      return errorResponse('Incorrect password.');

    const session = await createSession(
      student.id,
      CONFIG.USER_TYPES.STUDENT,
      '',
      student.name
    );

    return successResponse({
      userType: CONFIG.USER_TYPES.STUDENT,
      sessionToken: session.sessionToken,
      expiresAt: session.expiresAt,
      student: {
        id: student.id,
        rollNo: student.roll_no,
        year: student.year,
        classSec: student.class_sec,
        regNo: student.reg_no,
        name: student.name
      }
    });
  } catch (e) {
    return errorResponse('Server error: ' + e.message);
  }
}

async function getMyProfile(sessionToken) {
  try {
    const c = await verifyStudent(sessionToken);
    if (!c.valid) return c.error;

    const student = await findStudentByRegNo(c.session.userId);
    if (!student) return errorResponse('Student profile not found.');

    return successResponse({
      id: student.id,
      rollNo: student.roll_no,
      year: student.year,
      classSec: student.class_sec,
      regNo: student.reg_no,
      name: student.name
    });
  } catch (e) {
    return errorResponse('Server error: ' + e.message);
  }
}

async function addStudent(sessionToken, studentData) {
  try {
    const c = await verifyAuthority(sessionToken);
    if (!c.valid) return c.error;

    studentData = studentData || {};

    // Validate all required fields
    const requiredFields = ['rollNo', 'year', 'classSec', 'regNo', 'name', 'password'];
    for (const field of requiredFields) {
      if (!norm(studentData[field])) {
        return errorResponse(`${field} is required`);
      }
    }

    // Check if reg_no already exists
    const existing = await findStudentByRegNo(studentData.regNo);
    if (existing) return errorResponse('Register number already exists.');

    const { data, error } = await supabase
      .from('students')
      .insert({
        roll_no: norm(studentData.rollNo),
        year: norm(studentData.year),
        class_sec: norm(studentData.classSec),
        reg_no: norm(studentData.regNo),
        name: norm(studentData.name),
        password_hash: hashPassword(studentData.password),
        active: true
      })
      .select()
      .single();

    if (error) throw new Error(`Failed to add student: ${error.message}`);

    return successResponse({
      message: 'Student added successfully.',
      regNo: norm(studentData.regNo)
    });
  } catch (e) {
    return errorResponse('Server error: ' + e.message);
  }
}

async function updateStudent(sessionToken, regNo, updates) {
  try {
    const c = await verifyAuthority(sessionToken);
    if (!c.valid) return c.error;

    const student = await findStudentByRegNo(regNo);
    if (!student) return errorResponse('Student not found.');

    updates = updates || {};

    const updateData = {};
    if (updates.rollNo !== undefined) updateData.roll_no = updates.rollNo;
    if (updates.year !== undefined) updateData.year = updates.year;
    if (updates.classSec !== undefined) updateData.class_sec = updates.classSec;
    if (updates.name !== undefined) updateData.name = norm(updates.name);

    const { error } = await supabase
      .from('students')
      .update(updateData)
      .eq('id', student.id);

    if (error) throw new Error(`Failed to update student: ${error.message}`);

    return successResponse({
      message: 'Student updated successfully.',
      regNo: norm(regNo)
    });
  } catch (e) {
    return errorResponse('Server error: ' + e.message);
  }
}

async function deleteStudent(sessionToken, regNo) {
  try {
    const c = await verifyAuthority(sessionToken);
    if (!c.valid) return c.error;

    const student = await findStudentByRegNo(regNo);
    if (!student) return errorResponse('Student not found.');

    // Soft delete
    const { error } = await supabase
      .from('students')
      .update({ active: false })
      .eq('id', student.id);

    if (error) throw new Error(`Failed to delete student: ${error.message}`);

    return successResponse({
      message: 'Student deleted successfully.',
      regNo: norm(regNo)
    });
  } catch (e) {
    return errorResponse('Server error: ' + e.message);
  }
}

async function resetStudentPassword(sessionToken, regNo, newPassword) {
  try {
    const c = await verifyAuthority(sessionToken);
    if (!c.valid) return c.error;

    if (!norm(newPassword)) return errorResponse('New password required.');

    const student = await findStudentByRegNo(regNo);
    if (!student) return errorResponse('Student not found.');

    const { error } = await supabase
      .from('students')
      .update({ password_hash: hashPassword(newPassword) })
      .eq('id', student.id);

    if (error) throw new Error(`Failed to reset password: ${error.message}`);

    // Invalidate all active sessions for this student
    await supabase
      .from('sessions')
      .update({ active: false })
      .eq('user_id', student.id)
      .eq('user_type', CONFIG.USER_TYPES.STUDENT);

    return successResponse({
      message: 'Password reset successfully.',
      regNo: norm(regNo)
    });
  } catch (e) {
    return errorResponse('Server error: ' + e.message);
  }
}

async function editStudentDetails(sessionToken, originalRegNo, updates) {
  try {
    const authCheck = await verifyAuthority(sessionToken);
    if (!authCheck.valid) return authCheck.error;

    if (!norm(originalRegNo)) return errorResponse('Original register number is required.');

    updates = updates || {};

    const newRollNo = norm(updates.rollNo);
    const newYear = norm(updates.year);
    const newClassSec = norm(updates.classSec);
    const newRegNo = norm(updates.regNo);
    const newName = norm(updates.name);

    if (!newRollNo) return errorResponse('Roll number is required.');
    if (!newYear) return errorResponse('Year is required.');
    if (!newClassSec) return errorResponse('Class / Section is required.');
    if (!newRegNo) return errorResponse('Register number is required.');
    if (!newName) return errorResponse('Student name is required.');

    const student = await findStudentByRegNo(originalRegNo);
    if (!student) return errorResponse('Student not found.');

    // Check if new reg_no is already taken by someone else
    if (norm(originalRegNo) !== newRegNo) {
      const existing = await findStudentByRegNo(newRegNo);
      if (existing) return errorResponse('The new register number already belongs to another student.');
    }

    const { error } = await supabase
      .from('students')
      .update({
        roll_no: newRollNo,
        year: newYear,
        class_sec: newClassSec,
        reg_no: newRegNo,
        name: newName
      })
      .eq('id', student.id);

    if (error) throw new Error(`Failed to update student: ${error.message}`);

    // Invalidate sessions if reg_no changed
    if (norm(originalRegNo) !== newRegNo) {
      await supabase
        .from('sessions')
        .update({ active: false })
        .eq('user_id', student.id)
        .eq('user_type', CONFIG.USER_TYPES.STUDENT);
    }

    return successResponse({
      message: 'Student details updated successfully.',
      oldRegNo: norm(originalRegNo),
      student: {
        rollNo: newRollNo,
        year: newYear,
        classSec: newClassSec,
        regNo: newRegNo,
        name: newName
      }
    });
  } catch (e) {
    return errorResponse('Server error: ' + e.message);
  }
}

async function getStudents(sessionToken) {
  try {
    const c = await verifyAuthority(sessionToken);
    if (!c.valid) return c.error;

    const { data, error } = await supabase
      .from('students')
      .select('*')
      .eq('active', true)
      .order('name');

    if (error) throw new Error(`Failed to fetch students: ${error.message}`);

    const out = data.map(s => ({
      id: s.id,
      rollNo: s.roll_no,
      year: s.year,
      classSec: s.class_sec,
      regNo: s.reg_no,
      name: s.name
    }));

    return successResponse(out);
  } catch (e) {
    return errorResponse('Server error: ' + e.message);
  }
}

// ============================================================================
// AUTHORITY MANAGEMENT
// ============================================================================

async function loginAuthority(username, password) {
  try {
    const { data, error } = await supabase
      .from('authority')
      .select('*')
      .eq('username', norm(username))
      .eq('active', true)
      .single();

    if (error || !data) return errorResponse('Username not found or inactive.');

    if (!verifyPassword(password, data.password_hash))
      return errorResponse('Incorrect password.');

    const session = await createSession(
      data.id,
      CONFIG.USER_TYPES.AUTHORITY,
      upper(data.role),
      data.name
    );

    return successResponse({
      userType: CONFIG.USER_TYPES.AUTHORITY,
      sessionToken: session.sessionToken,
      expiresAt: session.expiresAt,
      role: upper(data.role),
      username: norm(username),
      name: data.name
    });
  } catch (e) {
    return errorResponse('Server error: ' + e.message);
  }
}

async function initializeAdmin(username, password, role, name) {
  try {
    if (!norm(username) || !norm(password) || !norm(role) || !norm(name))
      throw new Error('username, password, role and name are required');

    role = upper(role);
    if (!CONFIG.AUTHORITY_ROLES.includes(role))
      throw new Error('Invalid role: ' + role);

    // Check if admin already exists
    const { data: existing } = await supabase
      .from('authority')
      .select('*')
      .eq('username', norm(username))
      .single();

    if (existing) {
      return successResponse({ message: 'Admin already exists.', username: username });
    }

    const { data, error } = await supabase
      .from('authority')
      .insert({
        username: norm(username),
        password_hash: hashPassword(password),
        role: role,
        name: norm(name),
        active: true
      })
      .select()
      .single();

    if (error) throw new Error(`Failed to create admin: ${error.message}`);

    return successResponse({
      message: 'Admin created successfully.',
      username: norm(username),
      role: role
    });
  } catch (e) {
    return errorResponse('Admin setup error: ' + e.message);
  }
}

// ============================================================================
// CONTEST MANAGEMENT
// ============================================================================

async function findContestByContestId(contestId) {
  const { data, error } = await supabase
    .from('contests')
    .select('*')
    .eq('contest_id', norm(contestId))
    .single();

  return error ? null : data;
}

async function getContests(sessionToken) {
  try {
    const c = await verifyAuthentication(sessionToken);
    if (!c.valid) return c.error;

    const { data, error } = await supabase
      .from('contests')
      .select('*')
      .order('created_at', { ascending: false });

    if (error) throw new Error(`Failed to fetch contests: ${error.message}`);

    const out = data.map(c => ({
      id: c.id,
      contestId: c.contest_id,
      contestName: c.contest_name,
      contestLink: c.contest_link,
      description: c.description || '',
      createdBy: c.created_by,
      createdAt: c.created_at,
      status: upper(c.status) || 'ACTIVE',
      registeredCount: c.registered_count || 0
    }));

    return successResponse(out);
  } catch (e) {
    return errorResponse('Server error: ' + e.message);
  }
}

async function createContest(sessionToken, contestData) {
  try {
    const c = await verifyAuthority(sessionToken);
    if (!c.valid) return c.error;

    contestData = contestData || {};

    if (!norm(contestData.contestName) || !norm(contestData.contestLink))
      return errorResponse('Contest name and link are required.');

    const contestId = generateId('CONTEST');

    const { data, error } = await supabase
      .from('contests')
      .insert({
        contest_id: contestId,
        contest_name: norm(contestData.contestName),
        contest_link: norm(contestData.contestLink),
        description: norm(contestData.description || ''),
        created_by: c.session.userId,
        status: upper(contestData.status || 'ACTIVE'),
        registered_count: 0
      })
      .select()
      .single();

    if (error) throw new Error(`Failed to create contest: ${error.message}`);

    return successResponse({
      message: 'Contest created successfully.',
      contestId: contestId,
      id: data.id
    });
  } catch (e) {
    return errorResponse('Server error: ' + e.message);
  }
}

async function updateContest(sessionToken, contestId, updates) {
  try {
    const c = await verifyAuthority(sessionToken);
    if (!c.valid) return c.error;

    if (!norm(contestId)) return errorResponse('Contest ID required.');

    const contest = await findContestByContestId(contestId);
    if (!contest) return errorResponse('Contest not found.');

    updates = updates || {};
    const updateData = {};

    if (updates.contestName !== undefined && norm(updates.contestName))
      updateData.contest_name = norm(updates.contestName);
    if (updates.contestLink !== undefined)
      updateData.contest_link = norm(updates.contestLink);
    if (updates.description !== undefined)
      updateData.description = norm(updates.description);
    if (updates.status !== undefined)
      updateData.status = upper(updates.status);

    const { error } = await supabase
      .from('contests')
      .update(updateData)
      .eq('id', contest.id);

    if (error) throw new Error(`Failed to update contest: ${error.message}`);

    return successResponse({
      message: 'Contest updated successfully.',
      contestId: norm(contestId)
    });
  } catch (e) {
    return errorResponse('Server error: ' + e.message);
  }
}

async function deleteContest(sessionToken, contestId) {
  try {
    const c = await verifyAuthority(sessionToken);
    if (!c.valid) return c.error;

    const contest = await findContestByContestId(contestId);
    if (!contest) return errorResponse('Contest not found.');

    // Soft delete - mark as INACTIVE
    const { error } = await supabase
      .from('contests')
      .update({ status: 'INACTIVE' })
      .eq('id', contest.id);

    if (error) throw new Error(`Failed to delete contest: ${error.message}`);

    return successResponse({
      message: 'Contest deactivated successfully.',
      contestId: norm(contestId)
    });
  } catch (e) {
    return errorResponse('Server error: ' + e.message);
  }
}

async function deleteContestPermanently(sessionToken, contestId) {
  try {
    const c = await verifyAuthority(sessionToken);
    if (!c.valid) return c.error;

    if (!norm(contestId)) return errorResponse('Contest ID is required.');

    const contest = await findContestByContestId(contestId);
    if (!contest) return errorResponse('Contest not found.');

    // Delete responses for this contest
    await supabase
      .from('student_contest_responses')
      .delete()
      .eq('contest_id', contest.id);

    // Delete the contest itself
    const { error } = await supabase
      .from('contests')
      .delete()
      .eq('id', contest.id);

    if (error) throw new Error(`Failed to delete contest: ${error.message}`);

    return successResponse({
      message: 'Contest permanently deleted.',
      contestId: norm(contestId)
    });
  } catch (e) {
    return errorResponse('Server error: ' + e.message);
  }
}

async function getContestAnalytics(sessionToken, contestId) {
  try {
    const c = await verifyAuthority(sessionToken);
    if (!c.valid) return c.error;

    const contest = await findContestByContestId(contestId);
    if (!contest) return errorResponse('Contest not found.');

    const { data, error } = await supabase
      .from('student_contest_responses')
      .select('response')
      .eq('contest_id', contest.id);

    if (error) throw new Error(`Failed to fetch analytics: ${error.message}`);

    let yes = 0, no = 0, blank = 0;
    data.forEach(r => {
      if (r.response === 'YES') yes++;
      else if (r.response === 'NO') no++;
      else blank++;
    });

    const { data: students, error: studError } = await supabase
      .from('students')
      .select('id')
      .eq('active', true);

    if (studError) throw new Error(`Failed to count students: ${studError.message}`);

    const total = students.length;
    const pct = total ? Number(((yes * 100) / total).toFixed(2)) : 0;

    // Update registered count
    await supabase
      .from('contests')
      .update({ registered_count: yes })
      .eq('id', contest.id);

    return successResponse({
      totalStudents: total,
      yesCount: yes,
      noCount: no,
      noResponseCount: blank,
      registrationPercentage: pct
    });
  } catch (e) {
    return errorResponse('Server error: ' + e.message);
  }
}

async function getContestRegistrationList(sessionToken, contestId) {
  try {
    const c = await verifyAuthority(sessionToken);
    if (!c.valid) return c.error;

    if (!norm(contestId)) return errorResponse('Contest ID is required.');

    const contest = await findContestByContestId(contestId);
    if (!contest) return errorResponse('Contest not found.');

    const { data: students, error: studError } = await supabase
      .from('students')
      .select('*')
      .eq('active', true)
      .order('name');

    if (studError) throw new Error(`Failed to fetch students: ${studError.message}`);

    const { data: responses, error: respError } = await supabase
      .from('student_contest_responses')
      .select('*')
      .eq('contest_id', contest.id);

    if (respError) throw new Error(`Failed to fetch responses: ${respError.message}`);

    // Build response map
    const responseMap = {};
    responses.forEach(r => {
      responseMap[r.student_id] = r.response;
    });

    let registeredCount = 0, notRegisteredCount = 0, noResponseCount = 0;
    const studentList = students.map(s => {
      const response = responseMap[s.id] || 'NO_RESPONSE';
      let statusLabel = 'NO RESPONSE';

      if (response === 'YES') {
        registeredCount++;
        statusLabel = 'REGISTERED';
      } else if (response === 'NO') {
        notRegisteredCount++;
        statusLabel = 'NOT REGISTERED';
      } else {
        noResponseCount++;
      }

      return {
        id: s.id,
        rollNo: s.roll_no,
        year: s.year,
        classSec: s.class_sec,
        regNo: s.reg_no,
        name: s.name,
        status: response,
        statusLabel: statusLabel
      };
    });

    return successResponse({
      contest: {
        id: contest.id,
        contestId: norm(contestId),
        contestName: contest.contest_name,
        status: upper(contest.status) || 'ACTIVE'
      },
      totalStudents: studentList.length,
      registeredCount: registeredCount,
      notRegisteredCount: notRegisteredCount,
      noResponseCount: noResponseCount,
      students: studentList
    });
  } catch (e) {
    return errorResponse('Server error: ' + e.message);
  }
}

// ============================================================================
// CONTEST RESPONSE MANAGEMENT
// ============================================================================

async function submitContestResponse(sessionToken, contestId, response) {
  try {
    const c = await verifyStudent(sessionToken);
    if (!c.valid) return c.error;

    const newResponse = upper(response);
    if (newResponse !== 'YES' && newResponse !== 'NO')
      return errorResponse('Response must be YES or NO.');

    if (!norm(contestId)) return errorResponse('Contest ID is required.');

    const contest = await findContestByContestId(contestId);
    if (!contest) return errorResponse('Contest not found.');

    // Check if contest is still ACTIVE
    if (upper(contest.status) !== 'ACTIVE')
      return errorResponse('This contest is no longer active and is not accepting new registrations.');

    // Check if student already responded
    const { data: existing } = await supabase
      .from('student_contest_responses')
      .select('response')
      .eq('student_id', c.session.userId)
      .eq('contest_id', contest.id)
      .single();

    if (existing && existing.response !== 'NO_RESPONSE')
      return errorResponse(`You have already responded to this contest with ${existing.response}. Your response is already saved.`);

    // Create or update response
    const { error } = await supabase
      .from('student_contest_responses')
      .upsert({
        student_id: c.session.userId,
        contest_id: contest.id,
        response: newResponse
      });

    if (error) throw new Error(`Failed to submit response: ${error.message}`);

    // Update registered count
    const { data: responses } = await supabase
      .from('student_contest_responses')
      .select('id')
      .eq('contest_id', contest.id)
      .eq('response', 'YES');

    const count = responses ? responses.length : 0;

    await supabase
      .from('contests')
      .update({ registered_count: count })
      .eq('id', contest.id);

    return successResponse({
      message: 'Response saved successfully.',
      contestId: norm(contestId),
      response: newResponse,
      registeredCount: count,
      locked: true
    });
  } catch (e) {
    return errorResponse('Server error: ' + e.message);
  }
}

// ============================================================================
// STUDENT DASHBOARD
// ============================================================================

async function getStudentDashboard(sessionToken) {
  try {
    const c = await verifyStudent(sessionToken);
    if (!c.valid) return c.error;

    const student = await findStudentByRegNo(c.session.userId);
    if (!student) return errorResponse('Student not found.');

    const { data: contests, error: contestError } = await supabase
      .from('contests')
      .select('*')
      .eq('status', 'ACTIVE')
      .order('created_at', { ascending: false });

    if (contestError) throw new Error(`Failed to fetch contests: ${contestError.message}`);

    const { data: responses, error: respError } = await supabase
      .from('student_contest_responses')
      .select('*')
      .eq('student_id', student.id);

    if (respError) throw new Error(`Failed to fetch responses: ${respError.message}`);

    // Build response map
    const responseMap = {};
    responses.forEach(r => {
      responseMap[r.contest_id] = r.response;
    });

    let yesCount = 0, noCount = 0, blankCount = 0;
    const contestList = contests.map(c => {
      const response = responseMap[c.id] || 'NO_RESPONSE';
      if (response === 'YES') yesCount++;
      else if (response === 'NO') noCount++;
      else blankCount++;

      return {
        id: c.id,
        contestId: c.contest_id,
        contestName: c.contest_name,
        contestLink: c.contest_link,
        description: c.description || '',
        createdBy: c.created_by,
        createdAt: c.created_at,
        status: upper(c.status) || 'ACTIVE',
        registeredCount: c.registered_count || 0,
        studentResponse: response
      };
    });

    return successResponse({
      student: {
        id: student.id,
        rollNo: student.roll_no,
        year: student.year,
        classSec: student.class_sec,
        regNo: student.reg_no,
        name: student.name
      },
      registeredCount: yesCount,
      notRegisteredCount: noCount,
      noResponseCount: blankCount,
      contests: contestList
    });
  } catch (e) {
    return errorResponse('Server error: ' + e.message);
  }
}

// ============================================================================
// REQUEST MANAGEMENT
// ============================================================================

async function createCorrectionRequest(sessionToken, requestType, requestedChange, reason) {
  try {
    const c = await verifyStudent(sessionToken);
    if (!c.valid) return c.error;

    if (!norm(requestType) || !norm(requestedChange) || !norm(reason))
      return errorResponse('Request type, requested change, and reason are required.');

    const student = await findStudentByRegNo(c.session.userId);
    if (!student) return errorResponse('Student not found.');

    const id = generateId('REQ');
    const created = new Date().toISOString();

    const { data, error } = await supabase
      .from('requests')
      .insert({
        request_id: id,
        student_id: student.id,
        request_type: norm(requestType),
        requested_change: norm(requestedChange),
        reason: norm(reason),
        status: 'PENDING'
      })
      .select()
      .single();

    if (error) throw new Error(`Failed to create request: ${error.message}`);

    return successResponse({
      requestId: id,
      status: 'PENDING',
      createdAt: created
    });
  } catch (e) {
    return errorResponse('Server error: ' + e.message);
  }
}

async function getMyRequests(sessionToken) {
  try {
    const c = await verifyStudent(sessionToken);
    if (!c.valid) return c.error;

    const student = await findStudentByRegNo(c.session.userId);
    if (!student) return errorResponse('Student not found.');

    const { data, error } = await supabase
      .from('requests')
      .select('*')
      .eq('student_id', student.id)
      .order('created_at', { ascending: false });

    if (error) throw new Error(`Failed to fetch requests: ${error.message}`);

    const out = data.map(r => ({
      id: r.id,
      requestId: r.request_id,
      type: r.request_type,
      requestedChange: r.requested_change,
      reason: r.reason,
      date: r.created_at,
      status: upper(r.status).toLowerCase(),
      authorityResponse: r.authority_response || '',
      processedBy: r.processed_by || '',
      processedAt: r.processed_at || ''
    }));

    return successResponse(out);
  } catch (e) {
    return errorResponse('Server error: ' + e.message);
  }
}

async function getAllRequests(sessionToken) {
  try {
    const c = await verifyAuthority(sessionToken);
    if (!c.valid) return c.error;

    const { data, error } = await supabase
      .from('requests')
      .select(`
        *,
        students:student_id (
          reg_no,
          name
        )
      `)
      .order('created_at', { ascending: false });

    if (error) throw new Error(`Failed to fetch requests: ${error.message}`);

    const out = data.map(r => ({
      id: r.id,
      requestId: r.request_id,
      studentRegNo: r.students?.reg_no || '',
      studentName: r.students?.name || '',
      type: r.request_type,
      requestedChange: r.requested_change,
      reason: r.reason,
      date: r.created_at,
      status: upper(r.status).toLowerCase(),
      authorityResponse: r.authority_response || '',
      processedBy: r.processed_by || '',
      processedAt: r.processed_at || ''
    }));

    return successResponse(out);
  } catch (e) {
    return errorResponse('Server error: ' + e.message);
  }
}

async function getAuthorityRequestDetails(sessionToken, requestId) {
  try {
    const c = await verifyAuthority(sessionToken);
    if (!c.valid) return c.error;

    if (!norm(requestId)) return errorResponse('Request ID is required.');

    const { data: request, error: reqError } = await supabase
      .from('requests')
      .select(`
        *,
        students:student_id (
          id,
          reg_no,
          name,
          roll_no,
          year,
          class_sec
        )
      `)
      .eq('request_id', norm(requestId))
      .single();

    if (reqError || !request) return errorResponse('Request not found.');

    return successResponse({
      request: {
        id: request.id,
        requestId: request.request_id,
        studentRegNo: request.students?.reg_no || '',
        studentName: request.students?.name || '',
        type: request.request_type,
        requestedChange: request.requested_change,
        reason: request.reason,
        date: request.created_at,
        status: upper(request.status).toLowerCase(),
        authorityResponse: request.authority_response || '',
        processedBy: request.processed_by || '',
        processedAt: request.processed_at || ''
      },
      student: {
        id: request.students?.id || '',
        rollNo: request.students?.roll_no || '',
        year: request.students?.year || '',
        classSec: request.students?.class_sec || '',
        regNo: request.students?.reg_no || '',
        name: request.students?.name || ''
      }
    });
  } catch (e) {
    return errorResponse('Server error: ' + e.message);
  }
}

async function applyCorrectionRequest(sessionToken, requestId, originalRegNo, updates, authorityResponse) {
  try {
    const c = await verifyAuthority(sessionToken);
    if (!c.valid) return c.error;

    if (!norm(requestId) || !norm(originalRegNo))
      return errorResponse('Request ID and original register number are required.');

    updates = updates || {};
    const newRollNo = norm(updates.rollNo);
    const newYear = norm(updates.year);
    const newClassSec = norm(updates.classSec);
    const newRegNo = norm(updates.regNo);
    const newName = norm(updates.name);

    if (!newRollNo || !newYear || !newClassSec || !newRegNo || !newName)
      return errorResponse('All student details are required.');

    const request = await supabase
      .from('requests')
      .select('*')
      .eq('request_id', norm(requestId))
      .single();

    if (request.error || !request.data) return errorResponse('Request not found.');

    if (upper(request.data.status) !== 'PENDING')
      return errorResponse('This request has already been processed.');

    const student = await findStudentByRegNo(originalRegNo);
    if (!student) return errorResponse('Student not found.');

    if (norm(originalRegNo) !== newRegNo) {
      const existing = await findStudentByRegNo(newRegNo);
      if (existing) return errorResponse('The new register number already belongs to another student.');
    }

    // Update student
    const { error: updateError } = await supabase
      .from('students')
      .update({
        roll_no: newRollNo,
        year: newYear,
        class_sec: newClassSec,
        reg_no: newRegNo,
        name: newName
      })
      .eq('id', student.id);

    if (updateError) throw new Error(`Failed to update student: ${updateError.message}`);

    // Invalidate sessions if reg_no changed
    if (norm(originalRegNo) !== newRegNo) {
      await supabase
        .from('sessions')
        .update({ active: false })
        .eq('user_id', student.id)
        .eq('user_type', CONFIG.USER_TYPES.STUDENT);
    }

    // Approve request
    const processedAt = new Date().toISOString();
    const { error: reqError } = await supabase
      .from('requests')
      .update({
        status: 'APPROVED',
        authority_response: norm(authorityResponse) || 'Correction request approved and student details updated.',
        processed_by: c.session.userId,
        processed_at: processedAt
      })
      .eq('request_id', norm(requestId));

    if (reqError) throw new Error(`Failed to update request: ${reqError.message}`);

    return successResponse({
      message: 'Student details updated and request approved successfully.',
      requestId: norm(requestId),
      status: 'APPROVED',
      student: {
        rollNo: newRollNo,
        year: newYear,
        classSec: newClassSec,
        regNo: newRegNo,
        name: newName
      }
    });
  } catch (e) {
    return errorResponse('Server error: ' + e.message);
  }
}

async function approveRequest(sessionToken, requestId, authorityResponse) {
  try {
    const c = await verifyAuthority(sessionToken);
    if (!c.valid) return c.error;

    if (!norm(requestId) || !norm(authorityResponse))
      return errorResponse('Request ID and response are required.');

    const { data: request } = await supabase
      .from('requests')
      .select('*')
      .eq('request_id', norm(requestId))
      .single();

    if (!request) return errorResponse('Request not found.');
    if (upper(request.status) !== 'PENDING')
      return errorResponse('This request has already been processed.');

    const processedAt = new Date().toISOString();
    const { error } = await supabase
      .from('requests')
      .update({
        status: 'APPROVED',
        authority_response: norm(authorityResponse),
        processed_by: c.session.userId,
        processed_at: processedAt
      })
      .eq('request_id', norm(requestId));

    if (error) throw new Error(`Failed to approve request: ${error.message}`);

    return successResponse({
      message: 'Request approved.',
      requestId: norm(requestId),
      status: 'APPROVED'
    });
  } catch (e) {
    return errorResponse('Server error: ' + e.message);
  }
}

async function rejectRequest(sessionToken, requestId, authorityResponse) {
  try {
    const c = await verifyAuthority(sessionToken);
    if (!c.valid) return c.error;

    if (!norm(requestId) || !norm(authorityResponse))
      return errorResponse('Request ID and response are required.');

    const { data: request } = await supabase
      .from('requests')
      .select('*')
      .eq('request_id', norm(requestId))
      .single();

    if (!request) return errorResponse('Request not found.');
    if (upper(request.status) !== 'PENDING')
      return errorResponse('This request has already been processed.');

    const processedAt = new Date().toISOString();
    const { error } = await supabase
      .from('requests')
      .update({
        status: 'REJECTED',
        authority_response: norm(authorityResponse),
        processed_by: c.session.userId,
        processed_at: processedAt
      })
      .eq('request_id', norm(requestId));

    if (error) throw new Error(`Failed to reject request: ${error.message}`);

    return successResponse({
      message: 'Request rejected.',
      requestId: norm(requestId),
      status: 'REJECTED'
    });
  } catch (e) {
    return errorResponse('Server error: ' + e.message);
  }
}

// ============================================================================
// AUTHORITY DASHBOARD
// ============================================================================

async function getAuthorityDashboard(sessionToken) {
  try {
    const c = await verifyAuthority(sessionToken);
    if (!c.valid) return c.error;

    // Get total students
    const { data: students, error: studError } = await supabase
      .from('students')
      .select('id')
      .eq('active', true);

    if (studError) throw new Error(`Failed to fetch students: ${studError.message}`);

    // Get total responses
    const { data: responses, error: respError } = await supabase
      .from('student_contest_responses')
      .select('id')
      .eq('response', 'YES');

    if (respError) throw new Error(`Failed to fetch responses: ${respError.message}`);

    // Get pending requests
    const { data: requests, error: reqError } = await supabase
      .from('requests')
      .select('id')
      .eq('status', 'PENDING');

    if (reqError) throw new Error(`Failed to fetch requests: ${reqError.message}`);

    // Get contest summary
    const { data: contests, error: conError } = await supabase
      .from('contests')
      .select('*')
      .order('registered_count', { ascending: false });

    if (conError) throw new Error(`Failed to fetch contests: ${conError.message}`);

    const activeContests = contests.filter(c => upper(c.status) === 'ACTIVE').length;
    const inactiveContests = contests.filter(c => upper(c.status) !== 'ACTIVE').length;

    const contestSummary = contests.slice(0, 6).map(c => ({
      id: c.id,
      contestId: c.contest_id,
      contestName: c.contest_name,
      status: upper(c.status) || 'ACTIVE',
      registeredCount: c.registered_count || 0
    }));

    // Get recent requests
    const { data: recentReqData } = await supabase
      .from('requests')
      .select(`
        *,
        students:student_id (name)
      `)
      .eq('status', 'PENDING')
      .order('created_at', { ascending: false })
      .limit(5);

    const recentRequests = (recentReqData || []).map(r => ({
      id: r.id,
      requestId: r.request_id,
      studentName: r.students?.name || '',
      type: r.request_type,
      status: upper(r.status).toLowerCase(),
      date: r.created_at
    }));

    return successResponse({
      totalStudents: students.length,
      totalContests: contests.length,
      totalResponses: responses.length,
      pendingRequests: requests.length,
      activeContests: activeContests,
      inactiveContests: inactiveContests,
      contestSummary: contestSummary,
      recentRequests: recentRequests,
      authority: {
        username: c.session.userId,
        name: c.session.userName,
        role: c.session.role
      }
    });
  } catch (e) {
    return errorResponse('Server error: ' + e.message);
  }
}

// ============================================================================
// HTTP HANDLER
// ============================================================================

export default async function handler(req, res) {
  // Set CORS headers
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');

  // Handle preflight requests
  if (req.method === 'OPTIONS') {
    return res.status(200).end();
  }

  // Only allow POST requests
  if (req.method !== 'POST') {
    return res.status(405).json(errorResponse('Method not allowed.'));
  }

  try {
    // Validate request body
    if (!req.body || Object.keys(req.body).length === 0) {
      return res.status(400).json(errorResponse('Request body is empty.'));
    }

    // Enforce body size limit (1MB)
    const bodySize = JSON.stringify(req.body).length;
    if (bodySize > 1024 * 1024) {
      return res.status(413).json(errorResponse('Request payload too large.'));
    }

    const { fn, args } = req.body;

    // Map of allowed functions
    const allowedFunctions = {
      // Authentication
      loginStudent,
      loginAuthority,
      logout,

      // Student operations
      getMyProfile,
      getStudentDashboard,
      getMyRequests,
      addStudent,
      updateStudent,
      deleteStudent,
      resetStudentPassword,
      editStudentDetails,
      getStudents,

      // Contest operations
      getContests,
      createContest,
      updateContest,
      deleteContest,
      deleteContestPermanently,
      getContestAnalytics,
      getContestRegistrationList,
      submitContestResponse,

      // Request operations
      createCorrectionRequest,
      getAllRequests,
      getAuthorityRequestDetails,
      applyCorrectionRequest,
      approveRequest,
      rejectRequest,

      // Dashboard
      getAuthorityDashboard,

      // Admin setup
      initializeAdmin
    };

    // Validate function
    if (!Object.prototype.hasOwnProperty.call(allowedFunctions, fn)) {
      return res.status(400).json(errorResponse('Function not allowed.'));
    }

    // Execute function with provided arguments
    const result = await allowedFunctions[fn].apply(null, args || []);

    return res.status(200).json(result);
  } catch (error) {
    console.error('Server error:', error);
    return res.status(500).json(errorResponse('Backend error: ' + error.message));
  }
}
